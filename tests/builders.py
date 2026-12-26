"""Small builders for Kubernetes objects, so that each test shows only what matters."""

from datetime import datetime, timedelta, timezone

from superx.checks import CHECKS
from superx.cluster import RESOURCES, Cluster

NOW = datetime(2026, 1, 10, 12, 0, tzinfo=timezone.utc)


def ago(seconds):
    return (NOW - timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def meta(name, ns="shop", age=3600, **extra):
    out = {"name": name, "uid": f"uid-{name}", "creationTimestamp": ago(age), **extra}
    if ns:
        out["namespace"] = ns
    return out


def cond(kind, status, reason="", message="", age=3600):
    return {"type": kind, "status": status, "reason": reason, "message": message, "lastTransitionTime": ago(age)}


def node(name="n1", ready="True", message="", version="v1.36.0", **spec):
    return {"metadata": meta(name, None), "spec": spec, "status": {
        "conditions": [cond("Ready", ready, "Kubelet", message)], "nodeInfo": {"kubeletVersion": version},
        "allocatable": {"cpu": "4", "memory": "8Gi", "pods": "110"}}}


def pod(name="web-1", ns="shop", state=None, last=None, restarts=0, ready=False, phase="Running", container=None, labels=None, node="n1",
        conditions=None, owner=None, **metadata):
    spec = {"name": "app", "image": "app:1", "resources": {"requests": {"cpu": "100m", "memory": "64Mi"}, "limits": {"memory": "64Mi"}}, **(container or {})}
    m = meta(name, ns, labels=labels or {}, **metadata)
    if owner:
        m["ownerReferences"] = [{"kind": owner[0], "name": owner[1], "uid": f"uid-{owner[1]}", "controller": True}]
    status = {"name": "app", "ready": ready, "restartCount": restarts, "state": state or {"running": {}}}
    if last:
        status["lastState"] = {"terminated": last}
    return {"metadata": m, "spec": {"containers": [spec], **({"nodeName": node} if node else {})}, "status": {
        "phase": phase, "containerStatuses": [status] if node else [], "conditions": conditions or [cond("Ready", str(ready)), cond("PodScheduled", "True")]}}


def event(kind, name, reason, message, ns="shop", field=None, age=60):
    return {"metadata": meta(f"ev-{reason}-{name}", ns), "type": "Warning", "reason": reason, "message": message, "lastTimestamp": ago(age),
            "involvedObject": {"kind": kind, "namespace": ns, "name": name, **({"fieldPath": field} if field else {})}}


def crd(plural="databases", kind="Database", group="acme.example.com", **extra):
    return {"metadata": meta(f"{plural}.{group}", None), "spec": {
        "group": group, "scope": "Namespaced", "names": {"plural": plural, "kind": kind},
        "versions": [{"name": "v1", "served": True, "storage": True, "statusSubresource": True}], **extra},
        "status": {"storedVersions": ["v1"], "conditions": [cond("Established", "True"), cond("NamesAccepted", "True")]}}


def custom(name="main", kind="Database", of="databases.acme.example.com", status=None, spec=None, ns="shop", **metadata):
    out = {"_crd": of, "kind": kind, "metadata": meta(name, ns, **metadata), "spec": spec or {}}
    if status is not None:
        out["status"] = status
    return out


def cluster(meta_extra=None, errors=None, logs=None, **data):
    """A cluster in which everything that is not given is empty. DNS and kube-proxy exist, so these checks stay silent."""
    full = {name: [] for name in [*RESOURCES, "customresourcedefinitions", "customresources"]}
    full["nodes"] = [node()]
    system = [pod("coredns-1", "kube-system", ready=True, labels={"k8s-app": "kube-dns"}),
              pod("kube-proxy-1", "kube-system", ready=True, owner=("DaemonSet", "kube-proxy"))]
    full.update(data)
    full["pods"] = [*full["pods"], *system]
    for name in errors or {}:
        full.pop(name, None)
    return Cluster(full, errors or {}, {"collectedAt": NOW.isoformat(), "version": "v1.36.0", "readyzStatus": 200, "context": "test",
                                        "server": "https://test", **(meta_extra or {})}, logs)


assert CHECKS  # importing superx.checks registers all checks
