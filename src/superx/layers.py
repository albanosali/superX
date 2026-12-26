"""The layers of a cluster. A broken layer breaks everything above it, so the search starts at the lowest one that is broken."""

from __future__ import annotations

import re

from .models import Severity
from .util import labels

LAYERS = [
    ("infra", "Infrastructure", "Cluster API, the machines and Prism Central"),
    ("nodes", "Nodes", "kubelet, container runtime, disks and clocks"),
    ("control", "Control plane", "API server, etcd, scheduler and controller manager"),
    ("network", "Network", "CNI, DNS, load balancer and ingress"),
    ("storage", "Storage", "CSI, volumes and object store"),
    ("platform", "Platform services", "Flux, Kommander, operators and their custom resources"),
    ("login", "Sign-in", "Dex, OIDC and certificates for users"),
    ("apps", "Applications", "your own workloads"),
]
ORDER = {name: number for number, (name, _, _) in enumerate(LAYERS)}
BY_ID = {"LOG-PRISM-LOGIN": "infra", "LOG-ETCD-SPACE": "control", "LOG-ETCD-SLOW": "control", "LOG-CLOCK": "nodes", "LOG-CERT-EXPIRED": "platform", "LOG-DISK-FULL": "nodes",
         "LOG-DNS": "network", "LOG-NO-ROUTE": "network", "LOG-REGISTRY-LIMIT": "nodes", "LOG-LEADER-LOST": "control", "LOG-PANIC": "platform", "LOG-NODE-OOM": "nodes",
         "LOG-NODE-RUNTIME": "nodes", "POD-VOLUME-MOUNT": "storage", "BUN-INCOMPLETE": "apps", "POD-SANDBOX": "network"}
BY_AREA = {"CAPI": "infra", "NODE": "nodes", "CP": "control", "NET": "network", "STOR": "storage", "FLUX": "platform", "NKP": "platform", "CRD": "platform"}
BY_NAMESPACE = [
    (r"^(cap[a-z]*-(system|kubeadm.*)|caren-system|capi-.*)$", "infra"),
    (r"^(metallb-system|cilium.*|calico-.*|tigera-operator|kube-flannel|istio-system|traefik.*|projectcontour|ingress-nginx)$", "network"),
    (r"^(ntnx-system|rook-ceph.*|nutanix-csi.*|longhorn-system|democratic-csi)$", "storage"),
    (r"^(kommander.*|flux-system|cert-manager|kube-federation-system|git-operator-system|gatekeeper-system|argocd|reloader|ncr-system|tkg-system|vmware-.*|node-feature-discovery|kube-public|kube-node-lease|dkp-.*|nkp-.*)$", "platform"),
]
BY_NAME = [(r"^(etcd|kube-apiserver|kube-scheduler|kube-controller-manager)", "control"), (r"coredns|cilium|calico|kube-proxy|metallb|traefik(?!-forward-auth)|kube-vip|hubble", "network"),
           (r"(^|-)csi|cosi|rook|ceph|snapshot", "storage"), (r"dex|kube-oidc-proxy|traefik-forward-auth", "login"), (r"cluster-autoscaler|cloud-controller|capx|capi-", "infra")]
BY_GROUP = [(r"cluster\.x-k8s\.io$|nutanix\.com$", "infra"), (r"metallb|cilium|calico|gateway\.networking|traefik|istio|projectcontour", "network"), (r"csi|cosi|objectstorage|objectbucket|ceph|snapshot\.storage|longhorn", "storage"),
            (r"dex\.", "login")]


def layer_of(c, finding) -> str:
    area, name, ns = finding.knowledge.area, finding.name, finding.namespace or (finding.name if finding.kind == "Namespace" else "")
    if finding.id in BY_ID and finding.id != "POD-SANDBOX":
        return BY_ID[finding.id]
    if area in BY_AREA and finding.id not in ("NET-NO-READY", "NET-NO-MATCH", "NET-TARGET-PORT", "NET-INGRESS-BACKEND", "NET-ROUTE-BACKEND"):
        return BY_AREA[area]
    if finding.kind == "Node":
        return "nodes"
    groups = c.__dict__.setdefault("_kind_groups", {})
    if not groups:
        groups.update({x["spec"]["names"]["kind"]: x["spec"]["group"] for x in c.list("customresourcedefinitions")}, _="")
    for rules, text in ((BY_GROUP, groups.get(finding.kind, "")), (BY_NAMESPACE, ns)):
        hit = next((layer for pattern, layer in rules if text and re.search(pattern, text)), None)
        if hit and (hit != "platform" or not any(re.search(p, name) for p, _ in BY_NAME)):
            return hit
    if ns == "kube-system" or re.search(BY_NAMESPACE[-1][0], ns) or ns in platform_namespaces(c):
        return next((layer for pattern, layer in BY_NAME if re.search(pattern, name)), "platform")
    return "platform" if groups.get(finding.kind) else BY_ID.get(finding.id, "apps")


def platform_namespaces(c) -> set:
    """The workspace and project namespaces of NKP hold the platform applications."""
    if "_platform_ns" not in c.__dict__:
        c.__dict__["_platform_ns"] = {n["metadata"]["name"] for n in c.list("namespaces") if any("workspaces.kommander" in k or k.startswith("kommander.") for k in labels(n))} | {
            str((o.get("_refs") or {}).get("namespaceName")) for o in c.list("customresources") if o["kind"] == "Workspace"} | {
            # Kommander installs its applications with Kustomizations that read from its own Git repository.
            o["metadata"].get("namespace") for o in c.list("customresources") if o["kind"] == "Kustomization" and any(u.get("ns") == "kommander-flux" for u in (o.get("_refs") or {}).get("uses") or [])}
    return c.__dict__["_platform_ns"]


def triage(c, report) -> None:
    """Give each finding its layer, and count how many other findings it explains."""
    results = {}
    by_target = {(f.id, f.target): f for f in report.findings}
    for finding in report.findings:
        finding.layer = layer_of(c, finding)
        for cause in finding.caused_by:
            found = by_target.get((cause["id"], cause["target"]))
            if found:
                results.setdefault(id(found), []).append(finding)

    def everything(finding, seen):
        for item in results.get(id(finding), []):
            if id(item) not in seen:
                seen.add(id(item))
                everything(item, seen)
        return seen
    for finding in report.findings:
        finding.explains = len(everything(finding, set()) - {id(finding)})
    report.layers = []
    for name, title, about in LAYERS:
        mine = [f for f in report.findings if f.layer == name and f.severity >= Severity.MEDIUM and f.id != "BUN-INCOMPLETE"]
        report.layers.append({"id": name, "title": title, "about": about, "issues": len(mine), "causes": sum(not f.caused_by for f in mine),
                              "worst": str(max(f.severity for f in mine)) if mine else None})


def first(findings) -> list:
    """What to repair first: the causes, the most serious first. Of two equal ones the lower layer wins, then the one that explains more."""
    causes = [f for f in findings if not f.caused_by and f.severity >= Severity.MEDIUM and f.knowledge.area not in ("SEC", "BP", "BUN")]
    return sorted(causes, key=lambda f: (-f.severity, ORDER[f.layer], -f.explains, f.target))
