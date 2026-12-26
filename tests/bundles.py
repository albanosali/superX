"""Makes support bundles in the layout of the NKP collector (nutanix-cloud-native/troubleshoot, branch v0.134.1-d2iq).

`python tests/bundles.py <folder>` writes the two example bundles: a management cluster and one of its workload clusters.
All names and addresses are invented.
"""

from __future__ import annotations

import io
import json
import sys
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

NOW = datetime(2026, 3, 10, 9, 30, tzinfo=timezone.utc)
FLUX, HELM, SOURCE = "kustomize.toolkit.fluxcd.io", "helm.toolkit.fluxcd.io", "source.toolkit.fluxcd.io"
CAPI, INFRA, KCP = "cluster.x-k8s.io", "infrastructure.cluster.x-k8s.io", "controlplane.cluster.x-k8s.io"


def ago(seconds):
    return (NOW - timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def meta(name, ns=None, age=86400 * 20, **extra):
    return {"name": name, **({"namespace": ns} if ns else {}), "uid": f"uid-{ns}-{name}", "creationTimestamp": ago(age), **extra}


def cond(kind, status, reason="", message="", age=7200):
    return {"type": kind, "status": status, "reason": reason, "message": message, "lastTransitionTime": ago(age)}


class Maker:
    def __init__(self, cluster, namespace, nodes, crds=()):
        self.files, self.objects, self.name, self.ns = {}, {}, cluster, namespace
        self.crds = {}
        self.put("cluster-info/cluster_version.json", {"info": {"major": "1", "minor": "34", "gitVersion": "v1.34.3"}, "string": "v1.34.3"})
        for number, (name, role, ready) in enumerate(nodes):
            self.add("nodes", {"metadata": meta(name, annotations={f"{CAPI}/cluster-name": cluster, f"{CAPI}/cluster-namespace": namespace, f"{CAPI}/machine": name},
                                                labels={f"node-role.kubernetes.io/{role}": "", "konvoy.d2iq.io/node": "x", "kubernetes.io/hostname": name}),
                               "spec": {"providerID": f"nutanix://{number}"}, "status": {
                                   "conditions": [cond("Ready", "True" if ready else "Unknown", "KubeletReady" if ready else "NodeStatusUnknown", "" if ready else "Kubelet stopped posting node status.", 5400)],
                                   "nodeInfo": {"kubeletVersion": "v1.34.3"}, "allocatable": {"cpu": "8", "memory": "32Gi", "pods": "110"}}})
            self.add("leases", {"metadata": meta(name, "kube-node-lease"), "spec": {"renewTime": ago(3 + number if ready else 5400).replace("Z", ".000000Z"), "holderIdentity": name, "leaseDurationSeconds": 40}})
            if role == "control-plane":
                for part in ("etcd", "kube-apiserver", "kube-controller-manager", "kube-scheduler"):
                    self.pod(f"{part}-{name}", "kube-system", part, node=name, labels={"component": part, "tier": "control-plane"},
                             command=[part, "--service-cluster-ip-range=10.96.0.0/12", "--service-node-port-range=30000-32767"] if part == "kube-apiserver" else [part])
        for name in ("kube-scheduler", "kube-controller-manager"):
            self.add("leases", {"metadata": meta(name, "kube-system"), "spec": {"renewTime": ago(4).replace("Z", ".000000Z"), "holderIdentity": "cp", "leaseDurationSeconds": 15}})
        first = next(n for n, _, ready in nodes if ready)
        self.pod("coredns-1", "kube-system", "coredns", node=first, labels={"k8s-app": "kube-dns"})
        self.pod("cilium-aaaaa", "kube-system", "cilium-agent", node=first, labels={"k8s-app": "cilium"})
        self.service("kube-dns", "kube-system", {"k8s-app": "kube-dns"}, 53, "10.96.0.10")
        for crd in crds:
            self.crd(*crd)

    def put(self, path, content):
        self.files[path] = content if isinstance(content, str) else json.dumps(content, indent=2)

    def add(self, kind, obj):
        self.objects.setdefault(kind, []).append(obj)
        ns = obj["metadata"].get("namespace")
        if ns and not any(n["metadata"]["name"] == ns for n in self.objects.get("namespaces", [])):
            self.objects.setdefault("namespaces", []).append({"metadata": meta(ns), "spec": {"finalizers": ["kubernetes"]}, "status": {"phase": "Active"}})
        return obj

    def pod(self, name, ns, container, node="", ready=True, state=None, restarts=0, labels=None, command=None, owner=None, phase=None, spec=None, log=None, previous=None):
        box = {"name": container, "image": f"registry.example.com/{container}:1.0", "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"memory": "256Mi"}},
               **({"command": command} if command else {})}
        m = meta(name, ns, labels=labels or {})
        if owner:
            m["ownerReferences"] = [{"apiVersion": "apps/v1", "kind": owner[0], "name": owner[1], "uid": f"uid-{ns}-{owner[1]}", "controller": True}]
        self.add("pods", {"metadata": m, "spec": {"containers": [box], **({"nodeName": node} if node else {}), **(spec or {})}, "status": {
            "phase": phase or "Running", "containerStatuses": [{"name": container, "ready": ready, "restartCount": restarts, "image": box["image"], "imageID": "", "state": state or {"running": {"startedAt": ago(8000)}}}],
            "conditions": [cond("PodScheduled", "True"), cond("Ready", str(ready))]}})
        if log is not None:
            self.put(f"pod-logs/{ns}/{name}-{container}.log", log)
        if previous is not None:
            self.put(f"pod-logs/{ns}/{name}-{container}-previous.log", previous)

    def deployment(self, name, ns, container, ready=True, labels=None, annotations=None, **pod):
        tags = {"app": name, **(labels or {})}
        rs = f"{name}-7d9f8b6c5"
        self.add("deployments", {"metadata": meta(name, ns, labels=labels or {}, annotations=annotations or {}), "spec": {"replicas": 1, "selector": {"matchLabels": {"app": name}}, "template": {
            "metadata": {"labels": tags}, "spec": {"containers": [{"name": container, "image": f"registry.example.com/{container}:1.0"}]}}},
            "status": {"replicas": 1, "readyReplicas": int(ready), "availableReplicas": int(ready), "unavailableReplicas": int(not ready), "conditions": [cond("Available", str(ready), "MinimumReplicasUnavailable" if not ready else "", "")]}})
        self.add("replicasets", {"metadata": meta(rs, ns, labels=tags, ownerReferences=[{"apiVersion": "apps/v1", "kind": "Deployment", "name": name, "uid": f"uid-{ns}-{name}", "controller": True}]),
                                 "spec": {"replicas": 1, "selector": {"matchLabels": {"app": name}}, "template": {"metadata": {"labels": tags}, "spec": {"containers": [{"name": container, "image": "x"}]}}}, "status": {"replicas": 1}})
        self.pod(f"{rs}-x2x4z", ns, container, ready=ready, labels=tags, owner=("ReplicaSet", rs), **pod)

    def service(self, name, ns, selector, port, ip="", kind="ClusterIP", ingress=None, age=86400):
        self.add("services", {"metadata": meta(name, ns, age=age), "spec": {"type": kind, "selector": selector, "clusterIP": ip or "10.96.1.1", "ports": [{"port": port, "targetPort": port, "protocol": "TCP"}]},
                              "status": {"loadBalancer": {"ingress": [{"ip": ingress}]} if ingress else {}}})
        ready = [p for p in self.objects["pods"] if p["metadata"].get("namespace") == ns and all((p["metadata"].get("labels") or {}).get(k) == v for k, v in selector.items())]
        self.add("endpointslices", {"metadata": meta(f"{name}-abcde", ns, labels={"kubernetes.io/service-name": name}), "addressType": "IPv4", "ports": [{"port": port, "protocol": "TCP"}],
                                    "endpoints": [{"addresses": [f"10.244.0.{i + 2}"], "conditions": {"ready": p["status"]["conditions"][1]["status"] == "True"}, "targetRef": {"kind": "Pod", "namespace": ns, "name": p["metadata"]["name"]}}
                                                  for i, p in enumerate(ready)]})

    def event(self, kind, ns, name, reason, message, age=300):
        self.add("events", {"metadata": meta(f"{name}.{reason.lower()}", ns or "default", age=age), "type": "Warning", "reason": reason, "message": message, "count": 12, "firstTimestamp": ago(age + 3000), "lastTimestamp": ago(age),
                            "involvedObject": {"kind": kind, "name": name, **({"namespace": ns} if ns else {})}, "source": {"component": "test"}})

    def crd(self, group, kind, plural, version="v1", scope="Namespaced"):
        self.crds[kind if kind != "Cluster" else f"{kind}.{group}"] = (group, plural, version)
        self.add("custom-resource-definitions", {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": meta(f"{plural}.{group}"), "spec": {
            "group": group, "scope": scope, "names": {"kind": kind, "plural": plural, "singular": kind.lower(), "listKind": f"{kind}List"}, "versions": [
                {"name": version, "served": True, "storage": True, "subresources": {"status": {}}, "schema": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}}}]},
            "status": {"storedVersions": [version], "acceptedNames": {"kind": kind, "plural": plural}, "conditions": [cond("NamesAccepted", "True"), cond("Established", "True")]}})

    def cr(self, kind, name, ns, spec=None, status=None, **more):
        group, plural, version = self.crds[kind]
        self.objects.setdefault("custom", {}).setdefault((f"{plural}.{group}", ns), []).append(
            {"apiVersion": f"{group}/{version}", "kind": kind.split(".")[0], "metadata": meta(name, ns, **more), "spec": spec or {}, **({"status": status} if status else {})})
        if ns and not any(n["metadata"]["name"] == ns for n in self.objects.get("namespaces", [])):
            self.add("namespaces", {"metadata": meta(ns), "spec": {}, "status": {"phase": "Active"}})

    def write(self) -> dict:
        """path -> text. The collector writes one file for each namespace, with a List object or a plain array in it."""
        kinds = {"nodes": "Node", "pods": "Pod", "services": "Service", "events": "Event", "deployments": "Deployment", "replicasets": "ReplicaSet", "namespaces": "Namespace", "leases": "Lease", "endpointslices": "EndpointSlice", "configmaps": "ConfigMap",
                 "pvcs": "PersistentVolumeClaim", "daemonsets": "DaemonSet"}
        versions = {"deployments": "apps/v1", "replicasets": "apps/v1", "daemonsets": "apps/v1", "leases": "coordination.k8s.io/v1", "endpointslices": "discovery.k8s.io/v1"}
        out = dict(self.files)
        for kind, objects in self.objects.items():
            if kind == "custom":
                for (crd, ns), items in objects.items():
                    path = f"cluster-resources/custom-resources/{crd}" + (f"/{ns}" if ns else "")
                    out[path + ".json"] = json.dumps(items, indent=2)
                    out[path + ".yaml"] = yaml.safe_dump(items)  # older collectors write both
                continue
            for obj in objects:
                obj.setdefault("kind", kinds.get(kind)), obj.setdefault("apiVersion", versions.get(kind, "v1"))
            if kind in ("nodes", "namespaces", "custom-resource-definitions"):
                out[f"cluster-resources/{kind}.json"] = json.dumps({"kind": "List", "apiVersion": "v1", "metadata": {}, "items": objects}, indent=2)
            else:
                for ns in {o["metadata"]["namespace"] for o in objects}:
                    out[f"cluster-resources/{kind}/{ns}.json"] = json.dumps({"kind": f"{kinds[kind]}List", "apiVersion": versions.get(kind, "v1"), "metadata": {}, "items": [o for o in objects if o["metadata"]["namespace"] == ns]}, indent=2)
        for kind in ("statefulsets", "jobs", "cronjobs", "pvcs", "ingress", "daemonsets", "events", "configmaps"):  # the collector writes empty lists too
            if not any(p.startswith(f"cluster-resources/{kind}/") for p in out):
                out[f"cluster-resources/{kind}/default.json"] = json.dumps({"kind": "List", "apiVersion": "v1", "metadata": {}, "items": []})
        for kind in ("pvs", "storage-classes", "ingress-classes"):
            out[f"cluster-resources/{kind}.json"] = json.dumps({"kind": "List", "apiVersion": "v1", "metadata": {}, "items": []})
        out["version.yaml"] = "apiVersion: troubleshoot.sh/v1beta2\nkind: SupportBundle\nspec:\n  versionNumber: v0.134.1\n"
        return out

    def archive(self, path: Path, folder=None) -> Path:
        folder = folder or f"{self.name}-support-bundle-{NOW:%Y-%m-%dT%H_%M_%S}"
        with tarfile.open(path, "w:gz") as tar:
            for name, content in sorted(self.write().items()):
                data = content.encode()
                info = tarfile.TarInfo(f"{folder}/{name}")
                info.size, info.mtime = len(data), int(NOW.timestamp())
                tar.addfile(info, io.BytesIO(data))
        return path


FLUX_CRDS = [(FLUX, "Kustomization", "kustomizations"), (HELM, "HelmRelease", "helmreleases", "v2"), (SOURCE, "GitRepository", "gitrepositories"), (SOURCE, "OCIRepository", "ocirepositories")]


def ready(message="Applied revision: main@sha1:abc"):
    return {"conditions": [cond("Ready", "True", "ReconciliationSucceeded", message)], "observedGeneration": 1}


def kustomization(m, name, ns, status=None, depends=(), entries=()):
    m.cr("Kustomization", name, ns, {"interval": "6h", "path": f"./applications/{name}", "prune": True, "wait": True, "sourceRef": {"kind": "GitRepository", "name": "management", "namespace": "kommander-flux"},
                                     **({"dependsOn": [{"name": d} for d in depends]} if depends else {})}, {**(status or ready()), "inventory": {"entries": [{"id": e, "v": "v1"} for e in entries]}}, generation=1)


def management() -> Maker:
    m = Maker("nkp-mgmt", "default", [("nkp-mgmt-cp-1", "control-plane", True), ("nkp-mgmt-cp-2", "control-plane", True), ("nkp-mgmt-cp-3", "control-plane", True), ("nkp-mgmt-md-0-w1", "worker", True)], [
        *FLUX_CRDS, (CAPI, "Cluster", "clusters", "v1beta1"), (CAPI, "Machine", "machines", "v1beta1"), (CAPI, "MachineDeployment", "machinedeployments", "v1beta1"), (KCP, "KubeadmControlPlane", "kubeadmcontrolplanes", "v1beta1"),
        (INFRA, "NutanixCluster", "nutanixclusters", "v1beta1"), (INFRA, "NutanixMachine", "nutanixmachines", "v1beta1"), ("kommander.mesosphere.io", "KommanderCluster", "kommanderclusters", "v1beta1"),
        ("core.kubefed.io", "KubeFedCluster", "kubefedclusters", "v1beta1"), ("workspaces.kommander.mesosphere.io", "Workspace", "workspaces", "v1alpha1", "Cluster")])
    refused = 'nutanix prism converged v4 client error: status: 401 Unauthorized, invalid Nutanix credentials'
    m.deployment("capx-controller-manager", "capx-system", "manager", node="nkp-mgmt-md-0-w1", log="".join(
        f'E{NOW - timedelta(minutes=i):%m%d %H:%M:%S}.000001       1 controller.go:474] "Reconciler error" err="{refused}" controller="nutanixmachine" NutanixMachine="team-a/prod-1-md-0-w2"\n' for i in range(40, 0, -1)))
    m.deployment("source-controller", "kommander-flux", "manager", node="nkp-mgmt-md-0-w1", log='{"level":"info","ts":"%s","msg":"stored artifact"}\n' % ago(60))
    for cluster, ns, good in (("nkp-mgmt", "default", True), ("prod-1", "team-a", False), ("dev-1", "team-a", True)):
        tag = {f"{CAPI}/cluster-name": cluster}
        m.cr("Cluster." + CAPI, cluster, ns, {"infrastructureRef": {"kind": "NutanixCluster", "name": cluster}, "controlPlaneRef": {"kind": "KubeadmControlPlane", "name": f"{cluster}-cp"}, "controlPlaneEndpoint": {"host": "192.0.2.10", "port": 6443}},
             {"phase": "Provisioned", "conditions": [cond("Ready", "True") if good else cond("Ready", "False", "PrismClientInitFailed", refused), cond("InfrastructureReady", str(good), "" if good else "PrismClientInitFailed", "" if good else refused)]})
        m.cr("NutanixCluster", cluster, ns, {"prismCentral": {"address": "prism.example.com", "port": 9440, "credentialRef": {"kind": "Secret", "name": f"{cluster}-pc-credentials"}}},
             {"ready": good, "conditions": [cond("PrismClientInit", "True") if good else cond("PrismClientInit", "False", "PrismClientInitFailed", refused)]}, labels=tag)
        m.cr("KubeadmControlPlane", f"{cluster}-cp", ns, {"replicas": 1, "version": "v1.34.3", "machineTemplate": {"infrastructureRef": {"kind": "NutanixMachineTemplate", "name": cluster}}}, {"readyReplicas": 1, "conditions": [cond("Ready", "True")]}, labels=tag)
    tag = {f"{CAPI}/cluster-name": "prod-1"}
    m.cr("MachineDeployment", "prod-1-md-0", "team-a", {"clusterName": "prod-1", "replicas": 2, "template": {"spec": {"infrastructureRef": {"kind": "NutanixMachineTemplate", "name": "x"}}}},
         {"phase": "ScalingUp", "readyReplicas": 1, "conditions": [cond("Ready", "False", "WaitingForAvailableMachines", "Minimum availability requires 2 replicas, current 1 available")]}, labels=tag)
    for name, ok, node in (("prod-1-cp-1", True, "prod-1-cp-1"), ("prod-1-md-0-w1", True, "prod-1-md-0-w1"), ("prod-1-md-0-w2", False, "prod-1-md-0-w2")):
        m.cr("Machine", name, "team-a", {"clusterName": "prod-1", "infrastructureRef": {"kind": "NutanixMachine", "name": name}, "bootstrap": {"configRef": {"kind": "KubeadmConfig", "name": name}}},
             {"phase": "Running", "nodeRef": {"kind": "Node", "name": node}, "conditions": [cond("Ready", "True")] if ok else [cond("Ready", "False", "PrismClientInitFailed", refused), cond("InfrastructureReady", "False", "FailedVMTask", refused)]},
             labels=tag, ownerReferences=[{"kind": "MachineDeployment", "name": "prod-1-md-0", "uid": "uid-team-a-prod-1-md-0", "controller": True}] if "md-0" in name else [])
        m.cr("NutanixMachine", name, "team-a", {"providerID": f"nutanix://{name}"}, {"ready": ok, "conditions": [cond("VMProvisioned", "True")] if ok else [cond("VMProvisioned", "False", "FailedVMTask", f"failed to get VM {name}: {refused}")]},
             labels=tag, ownerReferences=[{"kind": "Machine", "name": name, "uid": f"uid-team-a-{name}", "controller": True}])
    m.cr("Workspace", "team-a", None, {"namespaceName": "team-a"}, {"namespaceRef": {"name": "team-a"}})
    m.cr("KommanderCluster", "prod-1", "team-a", {"clusterRef": {"capiCluster": {"name": "prod-1"}}}, {"phase": "Joined"})
    m.cr("KubeFedCluster", "prod-1-x7k2p", "kube-federation-system", {"apiEndpoint": "https://192.0.2.10:6443", "secretRef": {"name": "prod-1-x7k2p"}}, {"conditions": [cond("Ready", "True", "ClusterReady", "/healthz responded with ok")]})
    m.cr("GitRepository", "management", "kommander-flux", {"url": "https://git-operator-git.git-operator-system.svc/repositories/kommander/kommander.git", "secretRef": {"name": "kommander-git-credentials"}}, ready("stored artifact"))
    m.cr("OCIRepository", "traefik-39.0.7", "team-a", {"url": "oci://registry.example.com/charts/traefik", "certSecretRef": {"name": "nkp-oci-proxy-ca"}},
         {"conditions": [cond("Ready", "False", "AuthenticationFailed", "cannot get certSecretRef: secret 'team-a/nkp-oci-proxy-ca' not found")]})
    m.cr("HelmRelease", "traefik", "team-a", {"releaseName": "traefik", "chartRef": {"kind": "OCIRepository", "name": "traefik-39.0.7"}}, {"conditions": [cond("Ready", "False", "SourceNotReady", "OCIRepository 'team-a/traefik-39.0.7' is not ready")]})
    kustomization(m, "traefik", "team-a", {"conditions": [cond("Ready", "False", "HealthCheckFailed", "health check failed after 1m0s: timeout waiting for: [HelmRelease/team-a/traefik status: 'Failed']")]}, entries=[f"team-a_traefik_{HELM}_HelmRelease"])
    m.put("cluster-resources/auth-cani-list-errors.json", [])
    return m


def workload() -> Maker:
    m = Maker("prod-1", "team-a", [("prod-1-cp-1", "control-plane", True), ("prod-1-md-0-w1", "worker", True), ("prod-1-md-0-w2", "worker", False)], [
        *FLUX_CRDS, ("metallb.io", "IPAddressPool", "ipaddresspools", "v1beta1"), ("objectstorage.k8s.io", "BucketAccess", "bucketaccesses", "v1alpha1")])
    release = {f"{HELM}/name": "velero", f"{HELM}/namespace": "team-a"}
    m.deployment("velero", "team-a", "velero", ready=False, labels=release, annotations={"meta.helm.sh/release-name": "velero", "meta.helm.sh/release-namespace": "team-a"}, node="prod-1-md-0-w1", phase="Pending",
                 state={"waiting": {"reason": "ContainerCreating"}}, spec={"volumes": [{"name": "cloud-credentials", "secret": {"secretName": "dkp-velero"}}]})
    m.event("Pod", "team-a", "velero-7d9f8b6c5-x2x4z", "FailedMount", 'MountVolume.SetUp failed for volume "cloud-credentials" : secret "dkp-velero" not found', 40)
    m.cr("BucketAccess", "dkp-velero", "team-a", {"bucketClaimName": "dkp-velero", "credentialsSecretName": "dkp-velero"}, {"accessGranted": False, "conditions": [cond("Ready", "False", "BucketNotReady", "waiting for the bucket claim dkp-velero")]})
    m.cr("GitRepository", "management", "kommander-flux", {"url": "https://git-operator-git.git-operator-system.svc/x.git"}, ready("stored artifact"))
    m.cr("HelmRelease", "velero", "team-a", {"releaseName": "velero", "targetNamespace": "team-a", "chartRef": {"kind": "OCIRepository", "name": "velero-12.0.0"}},
         {"conditions": [cond("Stalled", "True", "RetriesExceeded", "Failed to install after 3 attempt(s)"), cond("Ready", "False", "InstallFailed", "Helm install failed for release team-a/velero with chart velero@12.0.0: context deadline exceeded")]})
    m.cr("OCIRepository", "velero-12.0.0", "team-a", {"url": "oci://registry.example.com/charts/velero"}, ready("stored artifact"))
    kustomization(m, "velero-pre-install", "team-a")
    kustomization(m, "velero-helmrelease", "team-a", {"conditions": [cond("Ready", "False", "HealthCheckFailed", "health check failed after 1m0s: timeout waiting for: [HelmRelease/team-a/velero status: 'Failed']")]}, ["velero-pre-install"], [f"team-a_velero_{HELM}_HelmRelease"])
    kustomization(m, "velero-post-install", "team-a", {"conditions": [cond("Ready", "False", "DependencyNotReady", "dependency 'team-a/velero-helmrelease' is not ready")]}, ["velero-helmrelease"])
    kustomization(m, "grafana-logging", "team-a")
    m.objects["custom"][(f"kustomizations.{FLUX}", "team-a")][-1]["spec"]["suspend"] = True
    m.cr("IPAddressPool", "metallb", "metallb-system", {"addresses": ["192.0.2.50-192.0.2.51"]})
    for name, ip in (("traefik", "192.0.2.50"), ("shop", "192.0.2.51"), ("reports", None)):
        m.deployment(name, "team-a" if name == "traefik" else "shop", name, node="prod-1-md-0-w1")
        m.service(name, "team-a" if name == "traefik" else "shop", {"app": name}, 443, kind="LoadBalancer", ingress=ip, age=9000)
    m.pod("etcd-extra", "kube-system", "etcd", node="prod-1-cp-1", labels={"k8s-app": "none"}, log="".join(
        '{"level":"warn","ts":"%s","msg":"apply request took too long","took":"412ms","expected-duration":"100ms"}\n' % ago(30 * i) for i in range(60, 0, -1)))
    for node in ("prod-1-cp-1", "prod-1-md-0-w1"):
        m.put(f"node-diagnostics/{node}/data/df", "Filesystem     Size  Used Avail Use%% Mounted on\n/dev/sda1       80G   %sG   3G  %s%% /\ntmpfs            16G     0   16G   0%% /dev/shm\n" % (("40", "50") if "cp" in node else ("77", "97")))
        m.put(f"node-diagnostics/{node}/data/journalctl_kubelet", "Mar 10 09:12:01 node kubelet[812]: E0310 09:12:01.100000     812 kubelet.go:2447] \"Skipping pod synchronization\" err=\"PLEG is not healthy: pleg was last seen active 3m9s ago\"\n" * (1 if "cp" in node else 6))
    m.put("node-diagnostics/prod-1-cp-1/data/certs_expiration_kubeadm", "CERTIFICATE                EXPIRES                  RESIDUAL TIME   CERTIFICATE AUTHORITY   EXTERNALLY MANAGED\nadmin.conf                 Mar 22, 2026 08:00 UTC   11d             ca                      no\n"
          "apiserver                  Mar 22, 2026 08:00 UTC   11d             ca                      no\n\nCERTIFICATE AUTHORITY   EXPIRES                  RESIDUAL TIME   EXTERNALLY MANAGED\nca                      Mar 20, 2035 08:00 UTC   9y              no\n")
    m.put("node-diagnostics/prod-1-md-0-w2/file-copy-error.txt", "[2026-03-10 09:29:00] failed to copy data from the pod container pause: timeout")
    m.put("cluster-resources/custom-resources/custom-resources-errors.json", {"bucketclaims.objectstorage.k8s.io": "the server could not find the requested resource"})
    return m


def examples(folder) -> list:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    return [management().archive(folder / "nkp-mgmt-support-bundle.tar.gz"), workload().archive(folder / "prod-1-support-bundle.tar.gz")]


if __name__ == "__main__":
    print(*examples(sys.argv[1] if len(sys.argv) > 1 else "examples/bundles"), sep="\n")
