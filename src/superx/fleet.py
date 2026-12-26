"""Several clusters together: which one manages which, and which problem in one cluster comes from another one.

In NKP the management cluster holds a Cluster object, the Machines and the federation objects of every workload cluster.
A node that is broken in the workload cluster has a Machine in the management cluster, and the reason is often there.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

from .checks.platform import CLUSTER_LABEL
from .layers import LAYERS, ORDER, first
from .models import Severity, key
from .util import condition, labels

NAME, SPACE = "cluster.x-k8s.io/cluster-name", "cluster.x-k8s.io/cluster-namespace"
UNREACHABLE = {"CP-UNREACHABLE", "CP-COMPONENT", "NODE-NOT-READY", "NODE-UNKNOWN", "NET-CNI", "CP-LEASE"}


@dataclass
class Member:
    """One cluster of the fleet."""

    id: str
    cluster: object
    report: object
    source: str = ""                                # the file or context that it came from
    name: str = ""                                  # the name that Cluster API gave it
    namespace: str = ""
    role: str = "cluster"                           # management, workload or cluster
    manager: str = ""                               # id of the member that manages it
    manages: list = field(default_factory=list)     # ids

    @property
    def title(self) -> str:
        return self.name or self.id


def capi_clusters(c) -> list:
    return [o for o in c.list("customresources") if o["kind"] == "Cluster" and o["_crd"] == "clusters.cluster.x-k8s.io"]


def identity(c) -> tuple:
    """Cluster API writes the name of the cluster on every node."""
    found = Counter()
    for node in c.list("nodes"):
        notes = node["metadata"].get("annotations") or {}
        if notes.get(NAME):
            found[(notes[NAME], notes.get(SPACE, ""))] += 1
    return found.most_common(1)[0][0] if found else ("", "")


def unique(name, taken) -> str:
    slug = re.sub(r"[^\w.-]+", "-", name).strip("-") or "cluster"
    out, number = slug, 2
    while out in taken:
        out, number = f"{slug}-{number}", number + 1
    return out


def describe(members: list) -> None:
    """Fill in name, role and manager of every member."""
    for m in members:
        m.name, m.namespace = identity(m.cluster)
        m.role, m.manager, m.manages = "cluster", "", []
    for m in members:
        known = capi_clusters(m.cluster)
        # A management cluster holds Cluster objects. (NKP can move them into the cluster that they describe: it then manages itself.)
        if known:
            m.role = "management"
        nodes = {n["metadata"]["name"] for n in m.cluster.list("nodes")}
        for other in members:
            if other is m or not known:
                continue
            theirs = {n["metadata"]["name"] for n in other.cluster.list("nodes")}
            for obj in known:
                meta = obj["metadata"]
                machines = {((x.get("status") or {}).get("nodeRef") or {}).get("name") or x["metadata"]["name"] for x in m.cluster.list("customresources")
                            if x["kind"] == "Machine" and labels(x).get(CLUSTER_LABEL) == meta["name"] and x["metadata"].get("namespace") == meta.get("namespace")}
                same_name = other.name == meta["name"] and other.namespace in ("", meta.get("namespace"))
                if (same_name or theirs & machines) and not (theirs & nodes):
                    other.name, other.namespace = other.name or meta["name"], other.namespace or meta.get("namespace", "")
                    other.manager = m.id
                    if other.id not in m.manages:
                        m.manages.append(other.id)
    for m in members:
        if m.manager and m.role == "cluster":
            m.role = "workload"


# ------------------------------------------------------------------ causes across clusters
def _about(m, other) -> list:
    """Objects on the management cluster `m` that describe the cluster `other`."""
    out = []
    for obj in m.cluster.list("customresources"):
        meta, refs = obj["metadata"], obj.get("_refs") or {}
        if labels(obj).get(CLUSTER_LABEL) == other.name and meta.get("namespace") == other.namespace:
            out.append(obj)
        elif obj["kind"] == "Cluster" and meta["name"] == other.name and meta.get("namespace") == other.namespace:
            out.append(obj)
        elif obj["kind"] in ("KommanderCluster", "KubeFedCluster") and (meta["name"].startswith(other.name) or any(u["kind"] == "Cluster" and u["name"] == other.name for u in refs.get("uses") or [])):
            out.append(obj)
    return out


def link(members: list) -> list:
    """Problems in two clusters that belong together. `sure`: the first one is the cause of the second one."""
    out, by_id = [], {m.id: m for m in members}

    def add(cause, cause_member, result, result_member, why, sure=True):
        out.append({"cause": (cause_member.id, cause), "result": (result_member.id, result), "why": why, "sure": sure})
    for other in members:
        m = by_id.get(other.manager)
        if not m:
            continue
        found = {}
        for f in m.report.findings:
            found.setdefault(f.key, []).append(f)
        nodes = {f.name: f for f in other.report.findings if f.id in ("NODE-NOT-READY", "NODE-UNKNOWN")}
        for obj in _about(m, other):
            here = found.get(key(obj["kind"], obj["metadata"].get("namespace"), obj["metadata"]["name"]), [])
            if obj["kind"] == "Machine":
                name = ((obj.get("status") or {}).get("nodeRef") or {}).get("name") or obj["metadata"]["name"]
                infra = [f for f in here if condition(obj, "InfrastructureReady").get("status") == "False"]
                if name in nodes and infra:
                    add(infra[0], m, nodes[name], other, "This is the machine of that node on the management cluster. Look at both.", sure=False)
                elif name in nodes and here:
                    add(nodes[name], other, here[0], m, "The node of this machine is broken inside the workload cluster.")
            if obj["kind"] in ("KommanderCluster", "KubeFedCluster") and here:
                broken = [f for f in first(other.report.findings) if f.id in UNREACHABLE]
                if broken:
                    add(broken[0], other, here[0], m, "The workload cluster itself has a problem.")
        login = [f for f in m.report.findings if f.id in ("LOG-PRISM-LOGIN",) and f.severity >= Severity.HIGH]
        for f in other.report.findings:
            if login and f.id == "LOG-PRISM-LOGIN":
                add(login[0], m, f, other, "Both clusters are refused by Prism Central, so the user or password is probably the same.")
    return out


def missing(members: list) -> list:
    """Clusters that a management cluster knows, but nobody gave a bundle for."""
    out = []
    for m in members:
        for obj in capi_clusters(m.cluster):
            meta = obj["metadata"]
            if any(o.name == meta["name"] and o.namespace in ("", meta.get("namespace")) for o in members):
                continue
            mine = [f for f in m.report.findings if f.severity >= Severity.MEDIUM and (f.name == meta["name"] or any(
                o["metadata"]["name"] == f.name and o["kind"] == f.kind and labels(o).get(CLUSTER_LABEL) == meta["name"] for o in m.cluster.list("customresources")))]
            out.append({"name": meta["name"], "namespace": meta.get("namespace", ""), "manager": m.id, "issues": len(mine), "worst": str(max(f.severity for f in mine)) if mine else None})
    return sorted(out, key=lambda x: (-x["issues"], x["name"]))


def overview(members: list) -> dict:
    """Everything the page "Start here" and the text report need."""
    from .history import fingerprint, score

    describe(members)
    links = link(members)
    blamed = {(member, id(f)) for x in links if x["sure"] for member, f in [x["result"]]}

    def row(m, f):
        return {"cluster": m.id, "clusterTitle": m.title, "role": m.role, "id": f.id, "title": f.knowledge.title, "severity": str(f.severity), "layer": f.layer, "target": f.target,
                "summary": f.summary, "explains": f.explains, "fingerprint": fingerprint(f), "fix": (f.fix_steps()[f.notes:] or f.fix_steps())[:2], "evidence": f.evidence[:3],
                "elsewhere": [{"cluster": x[b][0], "target": x[b][1].target, "fingerprint": fingerprint(x[b][1]), "why": x["why"]} for x in links for a, b in (("cause", "result"), ("result", "cause"))
                              if x[a][0] == m.id and x[a][1] is f]}
    start = [(f, m) for m in members for f in first(m.report.findings) if (m.id, id(f)) not in blamed]
    # The same severity: the lower layer first, then the management cluster, because the others depend on it.
    start.sort(key=lambda x: (-x[0].severity, ORDER[x[0].layer], x[1].role != "management", -x[0].explains, x[0].target))
    return {
        "start": [row(m, f) for f, m in start],
        "links": [{"cause": {"cluster": x["cause"][0], "target": x["cause"][1].target, "fingerprint": fingerprint(x["cause"][1])},
                   "result": {"cluster": x["result"][0], "target": x["result"][1].target, "fingerprint": fingerprint(x["result"][1])}, "why": x["why"], "sure": x["sure"]} for x in links],
        "missing": missing(members),
        "layers": [{"id": i, "title": t, "about": a} for i, t, a in LAYERS],
        "clusters": [{"id": m.id, "title": m.title, "namespace": m.namespace, "role": m.role, "manager": m.manager, "manages": m.manages, "source": m.source, "platform": m.report.platform.name,
                      "version": m.cluster.meta.get("version"), "collected": m.cluster.meta.get("collectedAt"), "score": score(m.report.findings), "severities": m.report.by_severity(),
                      "nodes": len(m.cluster.list("nodes")), "pods": len(m.cluster.list("pods")), "custom": len(m.cluster.list("customresources")), "layers": m.report.layers,
                      "complete": not (m.cluster.meta.get("bundleProblems"))} for m in members],
    }


def text(data: dict, paint, limit=10) -> str:
    """The short report for the terminal."""
    names = {x["id"]: x["title"] for x in data["clusters"]}
    many, out = len(names) > 1, []
    for c in data["clusters"]:
        broken = [x["title"] for x in c["layers"] if x["worst"] in ("CRITICAL", "HIGH")]
        counts = ", ".join(f"{n} {level.lower()}" for level, n in c["severities"].items() if n and level != "INFO") or "no problems"
        role = {"management": "management cluster", "workload": f"workload cluster of {names.get(c['manager'], '')}"}.get(c["role"], "cluster")
        out += [paint(c["title"], "1") + f"  {role}, {c['platform']} {c['version'] or ''}",
                f"  {c['nodes']} nodes, {c['pods']} Pods, {c['custom']} custom objects, collected {str(c['collected'])[:16].replace('T', ' ')} UTC",
                f"  {counts}" + (f". Broken layers, lowest first: {', '.join(broken)}" if broken else ""), ""]
    if not data["start"]:
        out.append("No problem was found that needs a repair.")
    else:
        out.append(paint("START HERE", "1") + " (causes only, the most serious first, then the lowest layer)")
    titles = {x["id"]: x["title"] for x in data["layers"]}
    for number, f in enumerate(data["start"][:limit], 1):
        color = {"CRITICAL": "1;31", "HIGH": "31", "MEDIUM": "33"}.get(f["severity"], "36")
        out += ["", f"{number:>2}. {paint(f['severity'], color)}  {f['title']}  [{f['id']}]",
                f"    {f['clusterTitle'] + ' | ' if many else ''}{titles[f['layer']]} | {f['target']}", f"    {f['summary']}"]
        if f["explains"]:
            out.append(f"    It explains {f['explains']} other {'problem' if f['explains'] == 1 else 'problems'}.")
        out += [f"    In {names.get(x['cluster'])}: {x['target']}. {x['why']}" for x in f["elsewhere"]]
        out += [f"    Fix: {step}" for step in f["fix"][:1]]
    if len(data["start"]) > limit:
        out += ["", f"and {len(data['start']) - limit} more causes"]
    for x in data["missing"]:
        out += ["", f"No bundle was given for the cluster {x['namespace']}/{x['name']}. {names[x['manager']]} " + (f"reports {x['issues']} problems with it. Collect one there too." if x["issues"] else "reports no problem with it.")]
    return "\n".join(out)
