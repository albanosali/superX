"""Finds out which Kubernetes platform this is, and what is different there.

The checks use the standard API and work everywhere. A platform changes three things: who can repair the control plane,
which namespaces belong to the platform, and which tool must be used for a change.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .util import labels


@dataclass
class Platform:
    id: str
    name: str
    signs: list = field(default_factory=list)      # why superX thinks so
    managed: bool = False                          # the provider runs the control plane
    owner: str = ""                                # who repairs the control plane
    control_plane: str = ""                        # how to repair the control plane here
    nodes: str = ""                                # how to repair or replace a node here
    parts: dict = field(default_factory=dict)      # network, service proxy, ingress, GitOps


NOTES = {
    "aks": ("Azure Kubernetes Service (AKS)", True, "Microsoft",
            "Azure runs the control plane, so you cannot log in to it. Look at `az aks show -g <group> -n <cluster>`, the \"Diagnose and solve problems\" page in the Azure portal, "
            "and the control plane logs (diagnostic settings). If the state is wrong, open a support request.",
            "Nodes belong to a node pool. Do not repair them by hand. Use `az aks nodepool list` and `az aks nodepool upgrade --node-image-only`, or delete the machine and let the pool replace it."),
    "eks": ("Amazon Elastic Kubernetes Service (EKS)", True, "AWS",
            "AWS runs the control plane, so you cannot log in to it. Look at `aws eks describe-cluster --name <cluster>` and the control plane logs in CloudWatch.",
            "Nodes belong to a node group. Replace a broken node instead of repairing it."),
    "gke": ("Google Kubernetes Engine (GKE)", True, "Google",
            "Google runs the control plane, so you cannot log in to it. Look at `gcloud container clusters describe <cluster>` and the operations list.",
            "Nodes belong to a node pool with auto-repair. Recreate a broken node instead of repairing it."),
    "openshift": ("Red Hat OpenShift", False, "",
                  "Operators run the control plane. Look at `oc get clusteroperators` and `oc adm must-gather`. Do not edit the static Pod files.",
                  "The Machine Config Operator manages the nodes. Look at `oc get machineconfigpool,nodes`, and do not change files on a node by hand."),
    "nkp": ("Nutanix Kubernetes Platform (NKP)", False, "",
            "Cluster API manages the control plane machines. On the management cluster look at `kubectl get clusters,machines,kubeadmcontrolplanes -A`. Replace a broken machine there instead of repairing it by hand.",
            "Cluster API manages the nodes. On the management cluster look at `kubectl get machines -A`. Delete the Machine of a broken node, and NKP creates a new one."),
    "tanzu": ("VMware Tanzu / vSphere Kubernetes Service", False, "",
              "Cluster API manages the control plane machines. On the Supervisor or management cluster look at `kubectl get clusters,machines -A`. Do not run kubeadm on the machines.",
              "Cluster API manages the nodes. Look at `kubectl get machines -A` on the Supervisor or management cluster. A MachineHealthCheck replaces broken nodes if it is set up."),
    "rke2": ("RKE2", False, "", "RKE2 runs the control plane as static Pods. Look at `sudo journalctl -u rke2-server` and /var/lib/rancher/rke2/agent/logs on the server node.",
             "Look at `sudo journalctl -u rke2-agent` on the node."),
    "k3s": ("K3s", False, "", "K3s runs the whole control plane in one process. Look at `sudo journalctl -u k3s` on the server node. There are no static Pods.",
            "The kubelet is a part of the k3s process. Look at `sudo journalctl -u k3s` or `sudo journalctl -u k3s-agent` on the node."),
    "k0s": ("k0s", False, "", "k0s runs the control plane as processes. Look at `sudo journalctl -u k0scontroller`.", "Look at `sudo journalctl -u k0sworker` on the node."),
    "microk8s": ("MicroK8s", False, "", "Look at `microk8s inspect` and `sudo journalctl -u snap.microk8s.daemon-kubelite`.", "Look at `microk8s inspect` on the node."),
    "minikube": ("minikube", False, "", "Look at `minikube logs`. A lab cluster is often faster to create again: `minikube delete && minikube start`.", "Look at `minikube logs`."),
    "kind": ("kind", False, "", "The nodes are containers. Open one with `docker exec -it <node> bash`. The static Pod files are in /etc/kubernetes/manifests.",
             "The nodes are containers. Look at `docker ps -a`, start one with `docker start <node>`, and read `docker exec <node> journalctl -u kubelet`."),
    "vanilla": ("Kubernetes (kubeadm or self-built)", False, "", "", ""),
}

SYSTEM_NAMESPACES = {"local-path-storage", "gatekeeper-system", "metallb-system", "cert-manager", "tigera-operator", "flux-system", "argocd", "istio-system",
                     "projectcontour", "traefik", "ingress-nginx", "envoy-gateway-system", "capi-system", "app-routing-system", "tkg-system", "tkg-system-public",
                     "tanzu-system", "tanzu-package-repo-global", "secretgen-controller", "pinniped-concierge", "pinniped-supervisor", "caren-system",
                     "kommander", "kommander-flux", "kommander-default-workspace", "ntnx-system", "git-operator-system", "caaph-system", "node-feature-discovery", "calico-system",
                     "calico-apiserver", "cilium-secrets"}
SYSTEM_PREFIXES = ("kube-", "openshift-", "vmware-system-", "tanzu-system-", "capi-", "capa-", "capz-", "capv-", "capx-", "capg-", "capd-", "cattle-", "gke-", "gmp-", "aks-", "calico-")


def is_system_namespace(name: str) -> bool:
    return name in SYSTEM_NAMESPACES or name.startswith(SYSTEM_PREFIXES)


def detect(c) -> Platform:
    if "_platform" in c.__dict__:
        return c.__dict__["_platform"]
    nodes = c.list("nodes")
    node_labels = {k for n in nodes for k in labels(n)}
    versions = " ".join([c.meta.get("version") or "", *(((n.get("status") or {}).get("nodeInfo") or {}).get("kubeletVersion", "") for n in nodes)])
    providers = {str((n.get("spec") or {}).get("providerID", "")).split(":")[0] for n in nodes}
    namespaces = {n["metadata"]["name"] for n in c.list("namespaces")}
    groups = {x["spec"]["group"] for x in c.list("customresourcedefinitions")}

    def label(prefix):
        return next((f"node label {x}" for x in sorted(node_labels) if x.startswith(prefix)), None)

    def namespace(*names):
        return next((f"namespace {x}" for x in names if x in namespaces), None)

    def group(*endings):
        return next((f"CRDs of {g}" for g in sorted(groups) for e in endings if g == e or g.endswith("." + e)), None)

    def version(text):
        return f"version contains {text}" if text in versions else None

    # Order matters: NKP can manage an EKS or AKS cluster, and then the cloud decides who repairs the control plane.
    rules = [
        ("aks", [label("kubernetes.azure.com/")]),
        ("eks", [label("eks.amazonaws.com/"), version("-eks")]),
        ("gke", [label("cloud.google.com/gke-"), version("-gke")]),
        ("openshift", [group("config.openshift.io") if "openshift-apiserver" in namespaces or "openshift-config" in namespaces else None]),
        ("nkp", [namespace("kommander", "kommander-flux", "caren-system"), label("konvoy.d2iq.io/"), group("kommander.mesosphere.io", "kommander.d2iq.io", "caren.nutanix.com")]),
        ("tanzu", [label("run.tanzu.vmware.com/"), namespace("vmware-system-tkg", "tkg-system", "vmware-system-auth"), group("run.tanzu.vmware.com"), version("+vmware")]),
        ("rke2", [version("+rke2")]), ("k3s", [version("+k3s")]), ("k0s", [version("+k0s")]),
        ("microk8s", [label("microk8s.io/")]), ("minikube", [label("minikube.k8s.io/")]),
        ("kind", ["providerID kind://" if "kind" in providers else None]),
    ]
    found = [(name, [s for s in signs if s]) for name, signs in rules]
    found = [(name, signs) for name, signs in found if signs]
    name, signs = found[0] if found else ("vanilla", [])
    title, managed, owner, control_plane, node_text = NOTES[name]
    result = Platform(name, title, signs, managed, owner, control_plane, node_text)
    also = [NOTES[n][0] for n, _ in found[1:]]
    if also:
        result.signs.append("also signs of " + ", ".join(also))
    result.parts = parts(c, name, groups)
    c.__dict__["_platform"] = result
    return result


def parts(c, platform: str, groups) -> dict:
    """The network parts of the cluster. They decide how traffic flows."""
    names = {p["metadata"]["name"] for p in c.list("pods")}

    def running(options):
        return [title for prefix, title in options if any(n.startswith(prefix) for n in names)]
    network = running([("cilium-", "Cilium"), ("calico-node", "Calico"), ("antrea-agent", "Antrea"), ("kube-flannel", "Flannel"), ("rke2-canal", "Canal"), ("canal", "Canal"), ("kindnet", "kindnet"), ("aws-node", "Amazon VPC CNI"),
                       ("azure-cns", "Azure CNI"), ("ovnkube-node", "OVN-Kubernetes"), ("weave-net", "Weave Net")])
    if not network and platform == "k3s":
        network = ["Flannel, built into K3s"]
    proxy = running([("kube-proxy", "kube-proxy")])
    if not proxy:
        proxy = [x for x in network if x in ("Cilium", "OVN-Kubernetes")] or (["built into K3s"] if platform == "k3s" else [])
    controllers = [(k["metadata"]["name"], (k.get("spec") or {}).get("controller", "")) for k in c.list("ingressclasses")]
    controllers += [(k["metadata"]["name"], (k.get("spec") or {}).get("controllerName", "")) for k in c.list("gatewayclasses")]
    ingress = [f"{name} ({controller})" for name, controller in controllers]
    extra = [title for g, title in (("traefik.io", "Traefik"), ("projectcontour.io", "Contour"), ("networking.istio.io", "Istio")) if g in groups]
    gitops = [title for g, title in (("kustomize.toolkit.fluxcd.io", "Flux"), ("argoproj.io", "Argo CD"), ("kappctrl.k14s.io", "kapp-controller"), ("cluster.x-k8s.io", "Cluster API")) if g in groups]
    return {"Pod network": network or ["not recognised"], "Service proxy": proxy or ["not recognised"], "Entry controllers": [*ingress, *(x for x in extra if not any(x.lower() in i.lower() for i in ingress))] or ["none"],
            "Managed by": gitops or ["nobody (changes with kubectl stay)"]}


# ------------------------------------------------------------------ advice for one finding
CONTROL_PLANE_IDS = {"CP-UNREACHABLE", "CP-READYZ", "CP-COMPONENT", "CP-LEASE", "CP-CERT-EXPIRY", "CP-ETCD-MEMBERS", "POD-NO-SCHEDULER"}
NODE_IDS = {"NODE-NOT-READY", "NODE-UNKNOWN", "NODE-PRESSURE", "NODE-NETWORK", "NODE-VERSION-SKEW", "POD-SANDBOX", "NODE-POD-CAPACITY"}


def advice(c, finding) -> list:
    """Lines that go in front of the general repair steps."""
    platform, out = detect(c), []
    if finding.id in CONTROL_PLANE_IDS and platform.control_plane and not (finding.id == "POD-NO-SCHEDULER" and finding.fix):
        out.append(f"{platform.name}: {platform.control_plane}")
    if finding.id in NODE_IDS and platform.nodes:
        out.append(f"{platform.name}: {platform.nodes}")
    return out


def managed_by(c, obj) -> str | None:
    """Who would undo a manual change of this object?"""
    if not obj:
        return None
    tags, notes = labels(obj), obj["metadata"].get("annotations") or {}
    for prefix, kind in (("kustomize.toolkit.fluxcd.io", "Kustomization"), ("helm.toolkit.fluxcd.io", "HelmRelease")):
        if f"{prefix}/name" in tags:
            return f"Flux manages this object with the {kind} {tags.get(prefix + '/namespace')}/{tags[prefix + '/name']}. Make the change in its Git repository or in its values. Flux undoes a change with kubectl."
    argo = tags.get("argocd.argoproj.io/instance") or str(notes.get("argocd.argoproj.io/tracking-id", "")).split(":")[0]
    if argo:
        return f"Argo CD manages this object with the Application {argo}. Make the change in its Git repository. Argo CD can undo a change with kubectl."
    if "kapp.k14s.io/app" in tags:
        return "kapp-controller manages this object with a package. Change the values of the PackageInstall (`kubectl get packageinstalls -A`). A change with kubectl is undone."
    if tags.get("kubernetes.azure.com/managedby") == "aks" or tags.get("addonmanager.kubernetes.io/mode") == "Reconcile":
        return "The platform manages this object (AKS or add-on manager) and undoes a change with kubectl. Use the settings of the platform."
    if tags.get("app.kubernetes.io/managed-by") == "Helm" and notes.get("meta.helm.sh/release-name"):
        return (f"Helm installed this object with the release {notes.get('meta.helm.sh/release-namespace')}/{notes['meta.helm.sh/release-name']}. "
                "Change the values and run `helm upgrade`. The next upgrade overwrites a change with kubectl.")
    return None
