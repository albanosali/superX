"""Runs the checks, merges equal findings and links results to their root cause."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .checks import CHECKS
from .checks.config import leftover_events
from .checks.custom import inventory
from .checks.platform import hints
from .layers import triage
from .models import AREAS, Finding, Severity, catalog, clean, key
from .platform import advice, detect, managed_by

# These findings describe a result. The real cause is another finding, if there is one.
SYMPTOMS = {"WORK-DEPLOYMENT", "WORK-STATEFULSET", "WORK-DAEMONSET", "NET-NO-READY", "NET-NO-MATCH", "NET-DNS", "NET-CNI",
            "CP-APISERVICE", "CP-WEBHOOK", "CP-LEASE", "CFG-NS-TERMINATING", "POD-UNSCHEDULABLE", "POD-NO-SCHEDULER",
            "POD-TERMINATING", "POD-EVICTED", "POD-SANDBOX", "POD-VOLUME-MOUNT", "WORK-CREATE-FAILED", "WORK-HPA",
            "WORK-PDB", "NET-INGRESS-BACKEND", "STOR-PVC-PENDING", "STOR-ATTACH", "CP-COMPONENT", "POD-CREATING-STUCK",
            "CR-UNHEALTHY", "CR-TERMINATING", "CR-NOT-RECONCILED", "CRD-TERMINATING", "CRD-CONVERSION", "NET-LB-PENDING", "POD-CONFIG-ERROR", "CFG-MISSING-REF",
            "FLUX-SOURCE", "FLUX-KUSTOMIZATION", "FLUX-RELEASE", "CAPI-CLUSTER", "CAPI-CONTROL-PLANE", "CAPI-MACHINE", "CAPI-POOL", "CAPI-INFRA", "NKP-CLUSTER-LINK"}
CHAINS = {"FLUX-KUSTOMIZATION", "FLUX-RELEASE", "CAPI-POOL", "CAPI-INFRA"}  # here one object can wait for another one of the same type
# These facts about a node break only some things. Do not blame them for everything that runs there.
ONLY_FOR = {"NODE-CORDONED": {"POD-UNSCHEDULABLE"}, "NODE-DISK-FULL": {"POD-EVICTED", "POD-SANDBOX"}, "NODE-OVERCOMMIT": {"POD-UNSCHEDULABLE", "POD-EVICTED"},
            "NODE-POD-CAPACITY": {"POD-UNSCHEDULABLE", "POD-SANDBOX"}, "NODE-CERT-EXPIRY": set(), "NODE-CLOCK": set()}
NOT_A_CAUSE = {"BP", "SEC", "EVT", "BUN"}

# Findings about the platform stay visible when the scan is limited to some namespaces.
PLATFORM = {"CP", "NODE", "CRD", "LOG", "BUN"}
PLATFORM_IDS = {"NET-DNS", "NET-CNI", "NET-PROXY"}

LOG_HINTS = [
    (r"connection refused|ECONNREFUSED", "The application cannot reach another service. Check that the service it names runs and has endpoints."),
    (r"no such host|could not resolve|name or service not known|ENOTFOUND|bad address|temporary failure in name resolution",
     "A name cannot be resolved. Check the Service name and namespace, then CoreDNS."),
    (r"address already in use|EADDRINUSE", "The port is already in use inside the Pod. Two containers in one Pod cannot use the same port."),
    (r"permission denied|EACCES|operation not permitted", "The process has no permission. Check runAsUser, fsGroup, readOnlyRootFilesystem and capabilities."),
    (r"read-only file system|EROFS", "The process writes to a read-only path. Mount an emptyDir volume there."),
    (r"out of memory|OutOfMemoryError|heap out of memory|cannot allocate memory", "The process has no memory left. Compare the heap size with the memory limit."),
    (r"x509|certificate signed by unknown|certificate has expired|certificate verify failed", "A TLS certificate is not trusted or has expired."),
    (r"password authentication failed|access denied for user|401 unauthorized|authentication failed", "A login is refused. Check the Secret with the user name and password."),
    (r"forbidden: User|is forbidden", "The ServiceAccount of the Pod has no permission in the Kubernetes API. Check its RoleBinding."),
    (r"no space left on device|ENOSPC", "A disk or volume is full."),
    (r"exec format error", "The program was built for another CPU type."),
    (r"no such file or directory|ENOENT|module not found|cannot find module", "A file is missing. Check the image, the working directory and the mounted volumes."),
    (r"timed? ?out|deadline exceeded|ETIMEDOUT", "Another service does not answer in time. Check the network, NetworkPolicies and that service."),
    (r"Loop .* detected|Loop detected", "CoreDNS sends queries to itself. The DNS server in /etc/resolv.conf of the node is wrong."),
]


@dataclass
class Report:
    findings: list
    meta: dict
    skipped: dict = field(default_factory=dict)  # check id -> reason
    counts: dict = field(default_factory=dict)
    hidden: int = 0
    unreadable: dict = field(default_factory=dict)  # resource -> reason
    custom: list = field(default_factory=list)  # one row for each CRD
    broken: dict = field(default_factory=dict)  # check -> error inside superX
    platform: object = None
    layers: list = field(default_factory=list)

    def worst(self):
        return max((f.severity for f in self.findings), default=None)

    def by_severity(self) -> dict:
        return {str(s): sum(f.severity == s for f in self.findings) for s in reversed(Severity)}


def merge(findings) -> list:
    """Ten Pods of one Deployment with the same problem are one finding with ten affected Pods."""
    merged = {}
    for item in findings:
        ident = (item.id, item.key, item.group)
        if ident in merged:
            first = merged[ident]
            first.affected += [a for a in item.affected if a not in first.affected]
            first.depends += [d for d in item.depends if d not in first.depends]
        else:
            merged[ident] = item
    return list(merged.values())


def link_causes(findings) -> None:
    by_key = {}
    for item in findings:
        for k in item.keys():
            by_key.setdefault(k, []).append(item)

    def reaches(start, goal, seen) -> bool:
        if start is goal:
            return True
        seen.add(id(start))
        return any(id(n) not in seen and reaches(n, goal, seen) for n in causes.get(id(start), []))

    causes = {}
    for item in findings:
        if item.id not in SYMPTOMS:
            continue
        for dependency in item.depends:
            for other in by_key.get(dependency, []):
                if item.id not in ONLY_FOR.get(other.id, SYMPTOMS):
                    continue
                if other.knowledge.area == "LOG" and not dependency.startswith("Logs/"):
                    continue  # a line in the log of a Pod does not prove that it broke the Pod
                if other is item or other.id == item.id and item.id not in CHAINS or other.knowledge.area in NOT_A_CAUSE or other.severity <= Severity.INFO:
                    continue
                if other in causes.get(id(item), []) or reaches(other, item, set()):
                    continue  # never two findings that blame each other
                causes.setdefault(id(item), []).append(other)
    for item in findings:
        item.caused_by = [{"id": o.id, "target": o.target} for o in causes.get(id(item), [])]


    # A cause is at least as serious as what it leads to. Repeat, because causes can form a chain.
    for _ in range(4):
        for item in findings:
            for other in causes.get(id(item), []):
                other.severity = max(other.severity, item.severity)


_MISSING = re.compile(r'\b(configmap|secret) "?([a-z0-9][\w.-]*)"?(?:,? which does not exist| does not exist| not found)', re.I)


def missing_objects(findings) -> None:
    """A Pod that waits for a Secret depends on whatever should create the Secret."""
    for item in findings:
        if item.knowledge.area not in ("POD", "CFG"):
            continue
        for text in [item.summary, *item.evidence]:
            for kind, name in _MISSING.findall(text):
                item.depends.append(key("Secret" if kind.lower() == "secret" else "ConfigMap", item.namespace, name))
                item.fix[:0] = [h for h in hints([f"{kind} {name}"], item.namespace, item.name) if h.startswith("NKP") and h not in item.fix]


def drop_repeated_references(findings) -> list:
    """The Pod check already names a missing ConfigMap, so do not report the same object twice."""
    said = {}
    for item in findings:
        if item.id != "CFG-MISSING-REF":
            said.setdefault(item.key, []).append(item.summary)
    return [f for f in findings if f.id != "CFG-MISSING-REF" or not any(
        re.search(rf"\b{re.escape(f.group.split('/')[-1])}\b", text) and "does not exist" in text for text in said.get(f.key, []))]


def order(finding) -> tuple:
    """Root causes first, then results. Inside each part the most serious first."""
    areas = list(AREAS)
    return (bool(finding.caused_by), -finding.severity, areas.index(finding.knowledge.area), finding.namespace or "", finding.name, finding.id)


def selected(check_id: str, only, skip) -> bool:
    def hit(patterns):
        return any(check_id == p.upper() or check_id.split("-")[0] == p.upper() for p in patterns)
    return (not only or hit(only)) and not hit(skip)


def explain_log(finding, lines) -> None:
    finding.log = lines
    text = "\n".join(lines)
    for pattern, hint in LOG_HINTS:
        if re.search(pattern, text, re.IGNORECASE):
            finding.fix.append(f"The log gives a hint: {hint}")
            break


def scan(cluster, only=(), skip=(), min_severity=Severity.INFO, exclude_namespaces=(), logs=True, log_lines=15,
         progress=lambda text: None) -> Report:
    raw, skipped, broken = [], {}, {}
    for item in CHECKS:
        # Run every check, also the ones that the user filtered out: they can be the cause of a visible finding.
        wanted = [i for i in item.ids if selected(i, only, skip)]
        missing = [n for n in item.needs if not cluster.has(n)]
        if missing:
            reason = ", ".join(f"{n}: {cluster.errors.get(n, 'not collected')}" for n in missing)
            skipped.update({i: reason for i in wanted})
            continue
        progress(f"check {item.name}")
        try:
            raw += list(item.run(cluster))
        except (KeyError, TypeError, AttributeError, ValueError, IndexError) as problem:
            # One object with an unexpected form must not stop all other checks. It is reported, never hidden.
            broken[item.name] = f"{type(problem).__name__}: {problem}"
            skipped.update({i: "error inside superX, please report it" for i in wanted})

    findings = drop_repeated_references(merge(raw))
    if cluster.has("events"):
        findings += leftover_events(cluster, findings)
    elif selected("EVT-WARNING", only, skip):
        skipped["EVT-WARNING"] = f"events: {cluster.errors.get('events', 'not collected')}"
    missing_objects(findings)
    link_causes(findings)

    for item in findings:
        notes = advice(cluster, item)
        item.local = detect(cluster).id in ("vanilla", "kind")
        if not item.local:
            item.fix = [s for s in item.fix if "kind load" not in s]
        owner = managed_by(cluster, find_object(cluster, item)) if item.kind != "Namespace" and item.knowledge.area not in ("EVT", "CP") else None
        notes += [owner] if owner else []
        item.fix[:0], item.notes = notes, len(notes)

    chosen = set(cluster.meta.get("selected") or [])

    def visible(f: Finding) -> bool:
        if not selected(f.id, only, skip) or f.namespace in exclude_namespaces:
            return False
        platform = f.knowledge.area in PLATFORM or f.id in PLATFORM_IDS
        return not chosen or f.namespace in chosen or f.namespace is None or platform

    findings = [f for f in findings if visible(f)]
    shown = sorted((f for f in findings if f.severity >= min_severity), key=order)
    if logs:
        for f in shown:
            if f.log_from:
                progress(f"log {f.log_from[1]}")
                explain_log(f, [line for line in cluster.logs(*f.log_from, lines=log_lines) if line.strip()])
                error = cluster.log_errors.get("/".join(f.log_from))
                if error and not f.log:
                    f.evidence.append(clean(f"log: cannot be read ({error})"))
    custom = inventory(cluster, findings) if cluster.has("customresourcedefinitions") else []
    counts = {name: len(cluster.list(name)) for name in ("nodes", "namespaces", "pods", "deployments", "services")}
    if custom:
        counts["CRDs"], counts["custom objects"] = len(custom), sum(row["objects"] for row in custom)
    report = Report(shown, cluster.meta, skipped, counts, len(findings) - len(shown), dict(cluster.errors), custom, broken, detect(cluster))
    triage(cluster, report)
    return report


def find_object(cluster, finding):
    from .views import TABLES

    resource = next((r for r, t in TABLES.items() if t[2] == finding.kind), None)
    if resource:
        return cluster.get(resource, finding.namespace, finding.name)
    return next((o for o in cluster.list("customresources") if o["kind"] == finding.kind and o["metadata"]["name"] == finding.name
                 and o["metadata"].get("namespace") == finding.namespace), None)


def all_ids() -> set:
    return set(catalog())
