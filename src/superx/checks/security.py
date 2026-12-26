from __future__ import annotations

from ..models import Finding, Severity
from ..util import short
from . import check
from .pods import per_namespace

SENSITIVE_PATHS = ("/", "/etc", "/var/run/docker.sock", "/run/containerd", "/var/lib/kubelet", "/root", "/proc", "/sys")


@check("SEC-PRIVILEGED", needs=["pods"])
def privileged(c):
    def test(pod):
        spec, out = pod["spec"], []
        out += [field for field in ("hostNetwork", "hostPID", "hostIPC") if spec.get(field)]
        for container in [*spec["containers"], *(spec.get("initContainers") or [])]:
            if (container.get("securityContext") or {}).get("privileged"):
                out.append(f"privileged ({container['name']})")
        for volume in spec.get("volumes") or []:
            path = (volume.get("hostPath") or {}).get("path")
            if path and any(path.rstrip("/") == p.rstrip("/") or (p != "/" and path.startswith(p + "/")) for p in SENSITIVE_PATHS):
                out.append(f"hostPath {path}")
        return out

    yield from per_namespace(c, "SEC-PRIVILEGED", test, "{count} with wide access to the node.")


@check("SEC-CLUSTER-ADMIN", "SEC-ANONYMOUS", needs=["clusterrolebindings", "rolebindings"])
def bindings(c):
    for resource, kind in (("clusterrolebindings", "ClusterRoleBinding"), ("rolebindings", "RoleBinding")):
        for binding in c.list(resource):
            meta, role = binding["metadata"], binding["roleRef"]["name"]
            subjects = binding.get("subjects") or []
            open_to = [s["name"] for s in subjects if s["name"] in ("system:anonymous", "system:unauthenticated")]
            if open_to and role != "system:public-info-viewer" and meta["name"] != "kubeadm:bootstrap-signer-clusterinfo":
                yield Finding("SEC-ANONYMOUS", kind, meta.get("namespace"), meta["name"],
                              f"{short(open_to)} has the role {role}.", evidence=[f"role: {binding['roleRef']['kind']} {role}"])
            if kind != "ClusterRoleBinding" or role != "cluster-admin":
                continue
            wide = [f"Group {s['name']}" for s in subjects if s["kind"] == "Group" and s["name"].startswith(("system:serviceaccounts", "system:authenticated"))]
            accounts = [f"ServiceAccount {s.get('namespace')}/{s['name']}" for s in subjects
                        if s["kind"] == "ServiceAccount" and (s.get("namespace") != "kube-system" or s["name"] == "default")]
            if wide or accounts:
                yield Finding("SEC-CLUSTER-ADMIN", kind, None, meta["name"], f"cluster-admin is given to {short(wide + accounts)}.",
                              severity=Severity.CRITICAL if wide else None)
