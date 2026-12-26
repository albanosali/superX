from __future__ import annotations

from ..models import Finding, Severity, key
from ..util import condition, duration, human, node_usage, quantity
from . import check


@check("NODE-NOT-READY", "NODE-UNKNOWN", "NODE-PRESSURE", "NODE-NETWORK", "NODE-CORDONED", needs=["nodes"])
def conditions(c):
    for node in c.list("nodes"):
        name = node["metadata"]["name"]
        ready = condition(node, "Ready")
        since = duration(c.age(ready.get("lastTransitionTime")))
        message = ready.get("message", "")
        if ready.get("status") == "Unknown":
            yield Finding("NODE-UNKNOWN", "Node", None, name, f"The kubelet has not reported for {since}.",
                          evidence=[f"{ready.get('reason')}: {message}"])
        elif ready.get("status") != "True":
            fix = []
            low = message.lower()
            if "cni" in low or "networkpluginnotready" in low or "network plugin" in low:
                fix = ["The message names the CNI. Install or repair the network plugin first (see NET-CNI)."]
            elif "container runtime" in low or "pleg" in low:
                fix = ["The message names the container runtime. On the node run `sudo systemctl status containerd` "
                       "and `sudo crictl info`."]
            yield Finding("NODE-NOT-READY", "Node", None, name, f"The node has been NotReady for {since}.",
                          evidence=[f"{ready.get('reason', 'no Ready condition')}: {message}"], fix=fix)
        for kind, resource in (("MemoryPressure", "memory"), ("DiskPressure", "disk"), ("PIDPressure", "process IDs")):
            state = condition(node, kind)
            if state.get("status") == "True":
                yield Finding("NODE-PRESSURE", "Node", None, name, f"The node has too little free {resource} ({kind}).",
                              evidence=[state.get("message")], group=kind)
        network = condition(node, "NetworkUnavailable")
        if network.get("status") == "True":
            yield Finding("NODE-NETWORK", "Node", None, name, "The network of the node is not set up.",
                          evidence=[f"{network.get('reason')}: {network.get('message')}"])
        if node["spec"].get("unschedulable"):
            total = len(c.list("nodes"))
            usable = sum(1 for n in c.list("nodes") if not n["spec"].get("unschedulable"))
            yield Finding("NODE-CORDONED", "Node", None, name, "The node takes no new Pods.",
                          evidence=[f"{usable} of {total} nodes accept new Pods"],
                          severity=Severity.HIGH if not usable else None)


@check("NODE-OVERCOMMIT", "NODE-POD-CAPACITY", needs=["nodes", "pods"])
def capacity(c):
    if c.meta.get("namespaces"):
        return  # with a limited scan not all Pods are known
    usage = node_usage(c)
    for node in c.list("nodes"):
        name = node["metadata"]["name"]
        size = node["status"].get("allocatable") or {}
        used = usage.get(name, {})
        full = []
        for resource in ("cpu", "memory"):
            total, taken = quantity(size.get(resource)), used.get(resource, 0)
            if total and taken / total > 0.9:
                full.append(f"{resource}: {human(resource, taken)} of {human(resource, total)} "
                            f"requested ({taken / total:.0%})")
        if full:
            yield Finding("NODE-OVERCOMMIT", "Node", None, name, "Almost everything on this node is reserved.",
                          evidence=full)
        limit, count = quantity(size.get("pods")), used.get("pods", 0)
        if limit and count / limit > 0.9:
            yield Finding("NODE-POD-CAPACITY", "Node", None, name, f"{count} of {limit:.0f} possible Pods run here.")


def broken_nodes(c) -> set:
    return {n["metadata"]["name"] for n in c.list("nodes") if condition(n, "Ready").get("status") != "True"}


def node_key(name) -> list:
    return [key("Node", None, name)] if name else []
