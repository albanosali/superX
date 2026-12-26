"""Small helpers that several checks use."""

from __future__ import annotations

import re

from .models import key

_UNITS = {"": 1, "m": 1e-3, "u": 1e-6, "n": 1e-9, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15, "E": 1e18,
          "Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40, "Pi": 2**50, "Ei": 2**60}


def quantity(value) -> float:
    """Convert a Kubernetes quantity such as 500m, 1Gi or 2e3 to a number."""
    if value is None:
        return 0.0
    match = re.fullmatch(r"([+-]?[0-9.]+(?:[eE][+-]?[0-9]+)?)([a-zA-Z]*)", str(value).strip())
    if not match or match.group(2) not in _UNITS:
        return 0.0
    return float(match.group(1)) * _UNITS[match.group(2)]


def human(resource: str, value: float) -> str:
    if resource == "cpu":
        return f"{value:.2f}".rstrip("0").rstrip(".") + " CPU"
    if "memory" in resource or "storage" in resource:
        for unit in ("Ti", "Gi", "Mi", "Ki"):
            if abs(value) >= _UNITS[unit]:
                return f"{value / _UNITS[unit]:.1f}".rstrip("0").rstrip(".") + unit
    return f"{value:g}"


def duration(seconds: float) -> str:
    seconds = int(max(seconds, 0))
    for size, unit in ((86400, "d"), (3600, "h"), (60, "m")):
        if seconds >= size:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def labels(obj) -> dict:
    return obj["metadata"].get("labels") or {}


def matches(selector: dict | None, have: dict) -> bool:
    """LabelSelector semantics. An empty selector matches everything, None matches nothing."""
    if selector is None:
        return False
    if any(have.get(k) != v for k, v in (selector.get("matchLabels") or {}).items()):
        return False
    for rule in selector.get("matchExpressions") or []:
        name, operator, values = rule["key"], rule["operator"], rule.get("values") or []
        ok = {
            "In": have.get(name) in values,
            "NotIn": have.get(name) not in values,
            "Exists": name in have,
            "DoesNotExist": name not in have,
        }.get(operator, False)
        if not ok:
            return False
    return True


def controller_of(obj):
    for ref in obj["metadata"].get("ownerReferences") or []:
        if ref.get("controller"):
            return ref["kind"], ref["name"]
    return None


def workload_of(cluster, pod) -> tuple:
    """The object a person would edit: the Deployment and not the ReplicaSet, or the Pod itself."""
    ns = pod["metadata"].get("namespace")
    owner = controller_of(pod)
    if not owner:
        return "Pod", pod["metadata"]["name"]
    if owner[0] == "ReplicaSet":
        rs = cluster.get("replicasets", ns, owner[1])
        parent = controller_of(rs) if rs else None
        if parent:
            return parent
    if owner[0] == "Node":  # static Pod
        return "Pod", pod["metadata"]["name"]
    return owner


def pod_key(pod) -> str:
    return key("Pod", pod["metadata"].get("namespace"), pod["metadata"]["name"])


def condition(obj, kind: str) -> dict:
    for item in (obj.get("status") or {}).get("conditions") or []:
        if item.get("type") == kind:
            return item
    return {}


def is_ready(pod) -> bool:
    return condition(pod, "Ready").get("status") == "True"


def is_finished(pod) -> bool:
    return (pod.get("status") or {}).get("phase") in ("Succeeded", "Failed")


def is_control_plane(pod) -> bool:
    meta = pod["metadata"]
    return meta.get("namespace") == "kube-system" and labels(pod).get("tier") == "control-plane"


def event_time(event) -> str:
    return ((event.get("series") or {}).get("lastObservedTime") or event.get("lastTimestamp")
            or event.get("eventTime") or event.get("firstTimestamp")
            or event["metadata"].get("creationTimestamp") or "")


def events_for(cluster, kind: str, namespace, name: str, reasons=None) -> list:
    """Events of one object, newest first."""
    cache = cluster.__dict__.setdefault("_events_by_object", {})
    if not cache:
        for event in cluster.list("events"):
            obj = event.get("involvedObject") or {}
            cache.setdefault((obj.get("kind"), obj.get("namespace"), obj.get("name")), []).append(event)
        for group in cache.values():
            group.sort(key=event_time, reverse=True)
        cache.setdefault(None, [])
    found = cache.get((kind, namespace, name), [])
    return [e for e in found if not reasons or e.get("reason") in reasons]


def pod_events(cluster, pod, *reasons) -> list:
    meta = pod["metadata"]
    return [e for e in events_for(cluster, "Pod", meta.get("namespace"), meta["name"], reasons)
            if not e["involvedObject"].get("uid") or e["involvedObject"]["uid"] == meta.get("uid")]


def pod_requests(pod) -> dict:
    """What the scheduler reserves for a Pod: the containers together, or the largest init container."""
    spec = pod["spec"]
    total, largest = {}, {}
    for container in spec.get("containers") or []:
        for name, value in ((container.get("resources") or {}).get("requests") or {}).items():
            total[name] = total.get(name, 0) + quantity(value)
    sidecars = {}
    for container in spec.get("initContainers") or []:
        requests = {n: quantity(v) for n, v in ((container.get("resources") or {}).get("requests") or {}).items()}
        if container.get("restartPolicy") == "Always":  # a sidecar keeps running
            for name, value in requests.items():
                sidecars[name] = sidecars.get(name, 0) + value
        else:
            for name, value in requests.items():
                largest[name] = max(largest.get(name, 0), value + sidecars.get(name, 0))
    result = {}
    for name in {*total, *largest, *sidecars}:
        result[name] = max(total.get(name, 0) + sidecars.get(name, 0), largest.get(name, 0))
    for name, value in ((spec.get("resources") or {}).get("requests") or {}).items():
        result[name] = quantity(value)  # Pod-level resources win
    for name, value in (spec.get("overhead") or {}).items():
        result[name] = result.get(name, 0) + quantity(value)
    return result


def node_usage(cluster) -> dict:
    """node name -> {resource: reserved, "pods": count}"""
    if "_node_usage" not in cluster.__dict__:
        usage = {}
        for pod in cluster.list("pods"):
            node = pod["spec"].get("nodeName")
            if node and not is_finished(pod):
                entry = usage.setdefault(node, {"pods": 0})
                entry["pods"] += 1
                for name, value in pod_requests(pod).items():
                    entry[name] = entry.get(name, 0) + value
        cluster.__dict__["_node_usage"] = usage
    return cluster.__dict__["_node_usage"]


def short(items, limit: int = 5) -> str:
    items = list(items)
    more = f" and {len(items) - limit} more" if len(items) > limit else ""
    return ", ".join(str(i) for i in items[:limit]) + more


def similar(word: str, options) -> str | None:
    import difflib
    found = difflib.get_close_matches(word, list(options), n=1, cutoff=0.7)
    return found[0] if found else None
