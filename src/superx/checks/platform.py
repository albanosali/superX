"""Flux, Cluster API, Kommander and MetalLB. NKP is built from these, and other platforms use them too.

The generic check in custom.py reads the status of every custom resource. This file adds what is special for these types:
their own explanation, and the objects that they depend on, so that a long chain of errors leads back to one cause.
"""

from __future__ import annotations

import ipaddress
import re

from ..models import Finding, Severity, key
from ..refs import FLUX_SOURCES
from ..util import duration, labels, short
from . import check

SPECIAL = {"FLUX-SOURCE", "FLUX-KUSTOMIZATION", "FLUX-RELEASE", "CAPI-CLUSTER", "CAPI-CONTROL-PLANE", "CAPI-MACHINE", "CAPI-POOL", "CAPI-INFRA", "NKP-CLUSTER-LINK"}
CLUSTER_LABEL = "cluster.x-k8s.io/cluster-name"


def special_id(crd) -> str | None:
    group, kind = crd["spec"]["group"], crd["spec"]["names"]["kind"]
    if group.endswith("toolkit.fluxcd.io"):
        return "FLUX-SOURCE" if kind in FLUX_SOURCES else {"Kustomization": "FLUX-KUSTOMIZATION", "HelmRelease": "FLUX-RELEASE"}.get(kind)
    if group == "cluster.x-k8s.io":
        return {"Cluster": "CAPI-CLUSTER", "Machine": "CAPI-MACHINE", "MachineDeployment": "CAPI-POOL", "MachineSet": "CAPI-POOL", "MachinePool": "CAPI-POOL"}.get(kind)
    if group == "controlplane.cluster.x-k8s.io":
        return "CAPI-CONTROL-PLANE"
    if group == "infrastructure.cluster.x-k8s.io":
        return "CAPI-INFRA"
    if kind in ("KubeFedCluster", "KommanderCluster"):
        return "NKP-CLUSTER-LINK"
    return None


# Words in a status message or a log line -> what to do. {ns} and {name} are the object that has the message.
MESSAGE_HINTS = [
    (r"nkp-oci-proxy-ca", "NKP: this Secret holds the CA of the OCI registry inside the management cluster. It is missing in the namespace of the workspace. Copy it from `kommander`: "
     "`kubectl -n kommander get secret nkp-oci-proxy-ca -o yaml | sed 's/namespace: kommander/namespace: {ns}/' | kubectl apply -f -`, then reconcile the source again."),
    (r"dkp-velero", "NKP: the Secret `dkp-velero` holds the login for the backup bucket. The object store (Rook Ceph or COSI) creates it. Look at the object store and its bucket claims first: `kubectl get objectbucketclaims,bucketaccesses -A`."),
    (r"dependency '?[^' ]+'? is not ready|dependencynotready", "This object only waits. Repair the dependency that the message names, and this one continues by itself."),
    (r"another operation \(install/upgrade/rollback\) is in progress", "An earlier Helm action was interrupted. Look at `helm -n {ns} history <release>`, then use `helm -n {ns} rollback <release>` to the last good revision, and reconcile the HelmRelease."),
    (r"(not yet valid|is before \d{4}-)", "The certificate is \"not yet valid\", so the clock of a machine is wrong. Compare `timedatectl` on the nodes and check chrony."),
    (r"certificate has expired", "A certificate has expired. Find out which one with `openssl s_client -connect <host>:<port>`, and renew it. If it is still valid, check the clock of the node."),
    (r"signed by unknown authority|unknown certificate authority", "The CA of the server is not known. Behind a TLS proxy or with a private registry, add its CA (Flux: `certSecretRef`, nodes: containerd and the system trust store)."),
    (r"prism|nutanix.*(401|403|unauthori[sz]ed|credential)|invalid nutanix credentials", "Prism Central refused the request or cannot be reached. Check the credentials: `kubectl -n {ns} get nutanixclusters -o yaml` names the Secret in "
     "`spec.prismCentral.credentialRef`. Test user, password and port 9440 from a node of the management cluster. The password may have expired or been changed."),
    (r"system disk image|failed to (find|get) image|image.*not found.*prism", "The OS image that the machine needs is not in Prism Central, or has another name. Upload it, or correct the image name in the machine template."),
    (r"failed to (find|get) subnet|no subnet", "The subnet name or UUID in the machine template does not exist on this Prism Element cluster."),
    (r"insufficient|not enough|capacity shortage|resource_exhausted|noavailablegpus", "The Nutanix cluster has no free capacity (CPU, memory, disk or GPU) for this machine. Free some, add a host, or use a smaller machine size."),
    (r"no such host|server misbehaving", "A name cannot be resolved. Check CoreDNS (`kubectl -n kube-system get pods -l k8s-app=kube-dns`) and the DNS server of the nodes."),
    (r"proxyconnect|proxy authentication required", "The HTTP proxy refuses the connection. Check HTTP_PROXY, HTTPS_PROXY and NO_PROXY of the platform. The Service and Pod networks, `.svc` and `.cluster.local` must be in NO_PROXY."),
    (r"toomanyrequests|too many requests|429", "The registry limits the number of downloads. Log in to the registry or use a mirror registry in your network."),
    (r"401|403|unauthori[sz]ed|authentication (required|failed)|denied", "A login is refused. Check the Secret that the object names (`secretRef`), and whether the user or token has expired."),
    (r"failed calling webhook|conversion webhook", "An admission or conversion webhook does not answer. Repair its Pod first. The message has the name of the Service."),
    (r"exceeded quota", "A ResourceQuota stops the new objects. See `kubectl -n {ns} describe quota`."),
    (r"field is immutable|cannot patch.*immutable", "Kubernetes does not allow a change of this field. Delete the object that the message names, and let the platform create it again. Save its data first if it has any."),
    (r"(secret|configmap)s? \"?'?[^ ]+ not found", "An object that is named in the message does not exist. Create it, or correct the reference."),
    (r"context deadline exceeded|timed out waiting|timeout", "Helm or Flux waited for the new objects, and they did not become ready in time. The real error is in the Pods of this release: `kubectl -n {ns} get pods` and `kubectl -n {ns} get events`."),
    (r"i/o timeout|no route to host|connection refused|tls handshake timeout", "The target does not answer. Check the network way, the firewall and NO_PROXY to the address in the message."),
]


def hints(texts, ns, name, limit=2) -> list:
    """The advice for a message, most special first."""
    out, text = [], "\n".join(texts)
    for pattern, advice in MESSAGE_HINTS:
        if re.search(pattern, text, re.I):
            out.append(advice.replace("{ns}", str(ns or "<namespace>")).replace("{name}", str(name)))
            if len(out) == limit:
                break
    return out


# ------------------------------------------------------------------ what an object depends on
def _index(c) -> dict:
    """Helm release and Cluster API cluster -> the objects that belong to them."""
    if "_platform_index" not in c.__dict__:
        releases, clusters = {}, {}
        for resource, kind in (("pods", "Pod"), ("deployments", "Deployment"), ("statefulsets", "StatefulSet"), ("daemonsets", "DaemonSet"), ("jobs", "Job"),
                               ("persistentvolumeclaims", "PersistentVolumeClaim"), ("services", "Service")):
            for obj in c.list(resource):
                meta, tags = obj["metadata"], labels(obj)
                me = key(kind, meta.get("namespace"), meta["name"])
                if tags.get("helm.toolkit.fluxcd.io/name"):
                    releases.setdefault((tags.get("helm.toolkit.fluxcd.io/namespace"), tags["helm.toolkit.fluxcd.io/name"]), []).append(me)
                release = (meta.get("annotations") or {}).get("meta.helm.sh/release-name") or (tags.get("app.kubernetes.io/instance") if kind == "Pod" else None)
                if release:
                    releases.setdefault(("helm", (meta.get("annotations") or {}).get("meta.helm.sh/release-namespace") or meta.get("namespace"), release), []).append(me)
        for obj in c.list("customresources"):
            name = labels(obj).get(CLUSTER_LABEL)
            if name:
                clusters.setdefault((obj["metadata"].get("namespace"), name), []).append(obj)
        c.__dict__["_platform_index"] = (releases, clusters)
    return c.__dict__["_platform_index"]


def depends_on(c, obj, check_id) -> list:
    meta, refs, status = obj["metadata"], obj.get("_refs") or {}, obj.get("status") or {}
    ns, name = meta.get("namespace"), meta["name"]
    releases, clusters = _index(c)
    out = [key(u["kind"], u.get("ns") or ns, u["name"]) for u in refs.get("uses") or []]
    if check_id == "FLUX-RELEASE":
        target = refs.get("targetNamespace") or ns
        release = refs.get("releaseName") or (f"{refs['targetNamespace']}-{name}" if refs.get("targetNamespace") else name)
        out += releases.get((ns, name), []) + releases.get(("helm", target, release), [])
        out.append(key("HelmChart", next((u.get("ns") or ns for u in refs.get("uses") or [] if u["kind"].endswith("Repository")), ns), f"{ns}-{name}"))
    if check_id == "FLUX-KUSTOMIZATION":
        entries = (status.get("inventory") or {}).get("entries") if isinstance(status.get("inventory"), dict) else None
        for entry in entries or []:
            parts = str((entry or {}).get("id", "")).split("_")  # namespace_name_group_Kind
            if len(parts) == 4:
                out.append(key(parts[3], parts[0] or None, parts[1].replace("__", ":")))
    if check_id.startswith("CAPI-") or check_id == "NKP-CLUSTER-LINK":
        node = (status.get("nodeRef") or {}).get("name") if isinstance(status.get("nodeRef"), dict) else None
        if node:
            out.append(key("Node", None, node))
        cluster = name if check_id == "CAPI-CLUSTER" else labels(obj).get(CLUSTER_LABEL)
        for other in clusters.get((ns, cluster), []) if check_id == "CAPI-CLUSTER" else []:
            out.append(key(other["kind"], ns, other["metadata"]["name"]))
        if check_id == "CAPI-INFRA" and cluster:  # a machine cannot work if the cluster object has no access to Prism Central
            for other in c.list("customresources"):
                if other["kind"] == "Cluster" and other["metadata"]["name"] == cluster and other["metadata"].get("namespace") == ns:
                    out += [key(u["kind"], u.get("ns") or ns, u["name"]) for u in (other.get("_refs") or {}).get("uses") or []]
        out.append(key("Logs", None, "LOG-PRISM-LOGIN"))
    me = key(obj["kind"], ns, name)
    return [k for k in dict.fromkeys(out) if k != me]


def extra(c, obj, check_id) -> list:
    """More evidence for one object"""
    status, refs, evidence = obj.get("status") or {}, obj.get("_refs") or {}, []
    if check_id == "CAPI-MACHINE":
        evidence += [f"phase: {status.get('phase')}" if status.get("phase") else "", f"node: {(status.get('nodeRef') or {}).get('name') or 'the machine never became a node'}"]
    if check_id in ("CAPI-MACHINE", "CAPI-INFRA", "CAPI-CLUSTER", "CAPI-CONTROL-PLANE"):
        if status.get("failureReason") or status.get("failureMessage"):
            evidence.append(f"failure: {status.get('failureReason')}: {status.get('failureMessage')}. Cluster API does not try again by itself.")
    if check_id in ("CAPI-POOL", "CAPI-CONTROL-PLANE"):
        evidence.append(f"machines: {status.get('readyReplicas') or 0} ready of {refs.get('replicas', status.get('replicas', 0))}")
    for name, title in (("endpoint", "API endpoint"), ("prismCentral", "Prism Central"), ("url", "url"), ("chart", "chart")):
        if refs.get(name):
            evidence.append(f"{title}: {refs[name]}")
    waits = [u for u in refs.get("uses") or [] if u["kind"] == obj["kind"]]
    if waits:
        evidence.append(f"dependsOn: {short(u['name'] for u in waits)}")
    return [e for e in evidence if e]


# ------------------------------------------------------------------ more checks
@check("CR-PAUSED", needs=["customresourcedefinitions", "customresources"])
def paused(c):
    special = {crd["metadata"]["name"]: special_id(crd) for crd in c.list("customresourcedefinitions")}
    for obj in c.list("customresources"):
        spec = obj.get("spec") or {}
        word = "suspended" if spec.get("suspend") else "paused" if spec.get("paused") else None
        if word and special.get(obj["_crd"]):
            meta = obj["metadata"]
            yield Finding("CR-PAUSED", obj["kind"], meta.get("namespace"), meta["name"], f"This {obj['kind']} is {word}, so its controller does nothing.",
                          evidence=[f"spec.{'suspend' if word == 'suspended' else 'paused'}: true", *extra(c, obj, special[obj["_crd"]])], variables={"kind": obj["_crd"]})


def addresses_in(text) -> list:
    """`10.0.0.1-10.0.0.9` or `10.0.0.0/28` -> (first, last) as numbers"""
    try:
        if "-" in text:
            first, last = (ipaddress.ip_address(x.strip()) for x in text.split("-", 1))
        else:
            net = ipaddress.ip_network(text.strip(), strict=False)
            first, last = net[0], net[-1]
        return [(int(first), int(last))] if first.version == last.version and int(last) >= int(first) else []
    except ValueError:
        return []


@check("NET-LB-POOL", needs=["services", "customresources"])
def address_pools(c):
    pools = [o for o in c.list("customresources") if o["kind"] == "IPAddressPool" and (o.get("_refs") or {}).get("addresses")]
    if not pools:
        return
    wanted = [s for s in c.list("services") if s["spec"].get("type") == "LoadBalancer"]
    given = {i["ip"]: s for s in wanted for i in ((s.get("status") or {}).get("loadBalancer") or {}).get("ingress") or [] if i.get("ip")}
    waiting = [s for s in wanted if not ((s.get("status") or {}).get("loadBalancer") or {}).get("ingress")]
    for pool in pools:
        ranges = [r for a in pool["_refs"]["addresses"] for r in addresses_in(a)]
        size = sum(last - first + 1 for first, last in ranges)
        used = [ip for ip in given if any(first <= _number(ip) <= last for first, last in ranges)]
        if not size or len(used) < size:
            continue
        meta = pool["metadata"]
        yield Finding("NET-LB-POOL", "IPAddressPool", meta.get("namespace"), meta["name"], f"All {size} addresses of this pool are used" + (f", and {len(waiting)} {'Service waits' if len(waiting) == 1 else 'Services wait'} for one." if waiting else "."),
                      evidence=[f"addresses: {short(pool['_refs']['addresses'])}", f"used by: {short(s['metadata'].get('namespace', '') + '/' + s['metadata']['name'] for ip, s in given.items() if ip in used)}",
                                f"waiting: {short(s['metadata'].get('namespace', '') + '/' + s['metadata']['name'] for s in waiting)}" if waiting else ""],
                      severity=Severity.HIGH if waiting else Severity.LOW, variables={"kind": pool["_crd"]})


def _number(ip) -> int:
    try:
        return int(ipaddress.ip_address(ip))
    except ValueError:
        return -1


@check("NODE-CLOCK", needs=["nodes", "leases"])
def clocks(c):
    """Every kubelet renews its lease every 10 seconds with the time of its own clock. A clock that runs ahead writes a time in the future."""
    from ..cluster import parse_time

    beats = {}
    for lease in c.list("leases"):
        if lease["metadata"].get("namespace") == "kube-node-lease":
            when = parse_time(lease["spec"].get("renewTime"))
            if when:
                beats[lease["metadata"]["name"]] = when
    if len(beats) < 3:
        return  # with two clocks nobody knows which one is wrong
    middle = sorted(beats.values())[len(beats) // 2]
    for name, when in sorted(beats.items()):
        ahead = (when - middle).total_seconds()
        if ahead > 60:
            yield Finding("NODE-CLOCK", "Node", None, name, f"The clock of this node is about {duration(ahead)} ahead of the other nodes.",
                          evidence=[f"last heartbeat of this node: {when:%Y-%m-%d %H:%M:%S} UTC", f"middle of all {len(beats)} nodes: {middle:%Y-%m-%d %H:%M:%S} UTC"])
