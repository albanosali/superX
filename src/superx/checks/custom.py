"""Custom resources: every CRD, and every object that was created from one."""

from __future__ import annotations

import re

from ..models import Finding, Severity, clean, key
from ..util import condition, duration, event_time, events_for, short
from . import check
from .control_plane import ready_endpoints
from .platform import depends_on, extra, hints, special_id

SETTLE = 120  # seconds that an operator gets before a state counts as a problem
# The Gateway API has its own check with better explanations.
OWN_CHECK = {"gateways.gateway.networking.k8s.io", "gatewayclasses.gateway.networking.k8s.io", "httproutes.gateway.networking.k8s.io"}

# Conditions where False is bad ...
GOOD_WHEN_TRUE = re.compile(
    r"^(ready|available|healthy|synced|accepted|programmed|resolvedrefs|reconciled|valid|validated|established|initialized|installed|deployed|"
    r"released|applied|succeeded|scheduled|configready|infrastructureready|controlplaneready|"
    r"prismclient\w*init|vmprovisioned|vmaddressesassigned|projectassigned|failuredomainsvalidated|metro(site)?validated|vhadomainpcresourcesvalidated)$|"  # Nutanix (CAPX)
    r"(ready|available|healthy|succeeded|valid)$", re.I)
NEGATED = re.compile(r"^(not|un|in(?=valid))", re.I)
# ... and conditions where True is bad.
BAD_WHEN_TRUE = re.compile(r"(failed|failure|error|degraded|stalled|offline|invalid|conflict|denied|unhealthy|unavailable|blocked|pressure|corrupted|notready)$", re.I)
# Reasons that describe normal waiting or a state that somebody wanted
INTENDED = re.compile(r"suspend|disabled|paused|dryrun|scaledtozero|deactivated", re.I)

BAD_STATES = {"failed", "failure", "error", "errored", "degraded", "faulted", "unhealthy", "invalid", "lost", "outofsync", "health_err", "health_warn",
              "rejected", "denied", "notready", "missing", "crashloopbackoff", "unavailable", "broken", "stalled"}
WRITES_NO_STATUS = {"IPAddressPool", "L2Advertisement", "BGPAdvertisement"}  # MetalLB has the field, but many versions never fill it
MILD_STATES = {"health_warn", "outofsync"}
WAITING_STATES = {"pending", "unknown", "waiting", "creating", "provisioning", "installing", "initializing"}
STATE_FIELDS = {"phase", "state", "health", "status", "robustness", "healthstatus", "syncstatus"}


def crd_label(crd) -> str:
    names = crd["spec"]["names"]
    return f"{names['kind']}.{crd['spec']['group']}"


def owned_by(c) -> dict:
    """uid of an owner -> keys of the objects that it created. This links an operator object to its broken Pods."""
    if "_owned" not in c.__dict__:
        owned = {}
        for resource, kind in (("deployments", "Deployment"), ("statefulsets", "StatefulSet"), ("daemonsets", "DaemonSet"), ("jobs", "Job"),
                               ("pods", "Pod"), ("persistentvolumeclaims", "PersistentVolumeClaim"), ("services", "Service"),
                               ("customresources", None)):
            for obj in c.list(resource):
                meta = obj["metadata"]
                for ref in meta.get("ownerReferences") or []:
                    owned.setdefault(ref.get("uid"), []).append(key(kind or obj["kind"], meta.get("namespace"), meta["name"]))
        c.__dict__["_owned"] = owned
    return c.__dict__["_owned"]


def objects_of(c, crd) -> list:
    index = c.__dict__.setdefault("_objects_by_crd", {})
    if not index:
        for obj in c.list("customresources"):
            index.setdefault(obj["_crd"], []).append(obj)
        index.setdefault("", [])
    return index.get(crd["metadata"]["name"], [])


# ------------------------------------------------------------------ definitions
@check("CRD-NOT-ESTABLISHED", "CRD-TERMINATING", "CRD-CONVERSION", "CRD-STORED-VERSION", needs=["customresourcedefinitions"])
def definitions(c):
    for crd in c.list("customresourcedefinitions"):
        meta, spec = crd["metadata"], crd["spec"]
        name = meta["name"]
        objects = objects_of(c, crd)
        if meta.get("deletionTimestamp"):
            overdue = c.age(meta["deletionTimestamp"])
            if overdue > SETTLE:
                held = [o for o in objects if o["metadata"].get("finalizers")]
                state = condition(crd, "Terminating")
                yield Finding("CRD-TERMINATING", "CustomResourceDefinition", None, name, f"The CRD has been Terminating for {duration(overdue)}.",
                              evidence=[f"{len(objects)} objects are left, {len(held)} of them have a finalizer",
                                        f"finalizers: {short(sorted({f for o in held for f in o['metadata']['finalizers']}))}" if held else "",
                                        f"message: {state.get('message')}" if state else ""],
                              depends=[object_key(o) for o in held])
            continue
        if c.age(meta.get("creationTimestamp")) < 30:
            continue
        accepted, established = condition(crd, "NamesAccepted"), condition(crd, "Established")
        broken = accepted if accepted.get("status") == "False" else established if established.get("status") != "True" else None
        if broken is not None:
            yield Finding("CRD-NOT-ESTABLISHED", "CustomResourceDefinition", None, name, "The API server does not serve this type.",
                          evidence=[f"{broken.get('type', 'Established')}={broken.get('status', 'not set')} ({broken.get('reason')}): {broken.get('message')}"])
            continue
        service = (((spec.get("conversion") or {}).get("webhook") or {}).get("clientConfig") or {}).get("service")
        read_error = (c.meta.get("customResourceErrors") or {}).get(name, "")
        if service and c.in_scope(service["namespace"]) and c.has("services") and c.has("endpointslices"):
            ns, target = service["namespace"], service["name"]
            exists = c.get("services", ns, target)
            if not exists or not ready_endpoints(c, ns, target):
                yield Finding("CRD-CONVERSION", "CustomResourceDefinition", None, name,
                              f"The conversion Service {ns}/{target} {'has no ready Pods' if exists else 'does not exist'}.",
                              evidence=[f"versions: {short(v['name'] for v in spec['versions'])}", f"superX cannot read the objects: {read_error}" if read_error else ""],
                              depends=[key("Service", ns, target)], fix=[f"Look at the Pods of the operator: `kubectl -n {ns} get pods`."])
        stored = (crd.get("status") or {}).get("storedVersions") or []
        current = next((v["name"] for v in spec["versions"] if v.get("storage")), None)
        old = [v for v in stored if v != current]
        if old:
            unserved = [v["name"] for v in spec["versions"] if v["name"] in old and not v.get("served")]
            yield Finding("CRD-STORED-VERSION", "CustomResourceDefinition", None, name, f"Objects can still be stored as {short(old)}. The current version is {current}.",
                          evidence=[f"storedVersions: {short(stored)}", f"no longer served: {short(unserved)}" if unserved else "", f"objects: {len(objects)}"])


# ------------------------------------------------------------------ objects
def object_key(obj) -> str:
    return key(obj["kind"], obj["metadata"].get("namespace"), obj["metadata"]["name"])


def make(c, crd, obj, check_id, summary, evidence, **more):
    meta = obj["metadata"]
    events = [e for e in events_for(c, obj["kind"], meta.get("namespace"), meta["name"]) if e.get("type") == "Warning"]
    if events:
        evidence = [*evidence, f"event ({duration(c.age(event_time(events[0])))} ago) {events[0].get('reason')}: {events[0].get('message')}"]
    owned = owned_by(c).get(meta.get("uid"), [])
    creates = (obj.get("_refs") or {}).get("creates")
    if creates is not None:
        more["provides"] = [key("Secret", meta.get("namespace"), creates or meta["name"])]
    return Finding(check_id, obj["kind"], meta.get("namespace"), meta["name"], summary, evidence=[f"CRD: {crd['metadata']['name']}", *evidence],
                   variables={"kind": crd["metadata"]["name"]}, depends=[*owned, *more.pop("depends", [])], **more)


def read_conditions(c, obj) -> list:
    """[(severity, text)] for each condition that shows a problem."""
    out = []
    conditions = (obj.get("status") or {}).get("conditions")
    for item in conditions if isinstance(conditions, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("type"), str):
            continue
        name, status, reason = item["type"], str(item.get("status")), str(item.get("reason") or "")
        since = c.age(item.get("lastTransitionTime")) if item.get("lastTransitionTime") else c.age(obj["metadata"].get("creationTimestamp"))
        if INTENDED.search(reason) or since < SETTLE:
            continue
        good = GOOD_WHEN_TRUE.search(name) and not NEGATED.search(name) and not BAD_WHEN_TRUE.search(name)
        text = f"{name}={status} for {duration(since)}" + (f" ({reason})" if reason else "") + f": {' '.join(str(item.get('message') or 'no message').split())}"
        if (good and status == "False") or (BAD_WHEN_TRUE.search(name) and status == "True"):
            main = name.lower() in ("ready", "available", "healthy", "established", "degraded", "failed", "stalled")
            out.append((Severity.HIGH if main else Severity.MEDIUM, text))
        elif good and status == "Unknown":
            out.append((Severity.MEDIUM, text))
    return out


def read_states(c, obj) -> list:
    """Many operators write a word such as phase: Failed instead of conditions."""
    out = []
    age = c.age(obj["metadata"].get("creationTimestamp"))

    def look(node, path, depth):
        for name, value in node.items() if isinstance(node, dict) else []:
            if name == "conditions":
                continue
            if isinstance(value, dict) and depth < 3:
                look(value, [*path, name], depth + 1)
            elif isinstance(value, str) and name.lower() in STATE_FIELDS:
                word = re.sub(r"[\s-]", "", value.lower())
                text = f"status.{'.'.join([*path, name])}: {value}"
                if word in BAD_STATES and age > SETTLE:
                    message = next((str(node[m]) for m in ("message", "reason", "error") if node.get(m)), "")
                    out.append((Severity.LOW if word in MILD_STATES else Severity.MEDIUM, text + (f" ({message})" if message else "")))
                elif word in WAITING_STATES and depth <= 1 and age > 5 * SETTLE:
                    out.append((Severity.LOW, f"{text}, object is {duration(age)} old"))
    look(obj.get("status") or {}, [], 0)
    return out


def wants_rest(obj) -> bool:
    return bool((obj.get("spec") or {}).get("suspend") or (obj.get("spec") or {}).get("paused"))


@check("CR-UNHEALTHY", "CR-TERMINATING", "CR-NOT-RECONCILED", "CR-POLICY-REPORT", "FLUX-SOURCE", "FLUX-KUSTOMIZATION", "FLUX-RELEASE", "CAPI-CLUSTER",
       "CAPI-CONTROL-PLANE", "CAPI-MACHINE", "CAPI-POOL", "CAPI-INFRA", "NKP-CLUSTER-LINK", needs=["customresourcedefinitions", "customresources"])
def objects(c):
    for crd in c.list("customresourcedefinitions"):
        silent = []
        has_status = any(v.get("statusSubresource") for v in crd["spec"]["versions"] if v.get("served"))
        found = objects_of(c, crd)
        for obj in found:
            meta, status = obj["metadata"], obj.get("status")
            if meta.get("deletionTimestamp"):
                overdue = c.age(meta["deletionTimestamp"])
                if overdue > SETTLE:
                    yield make(c, crd, obj, "CR-TERMINATING", f"The object should have been gone {duration(overdue)} ago.",
                               [f"finalizers: {short(meta.get('finalizers') or []) or 'none'}", *[t for _, t in read_conditions(c, obj)]])
                continue
            summary = obj.get("summary")
            if isinstance(summary, dict) and "fail" in summary:  # PolicyReport
                failed = (summary.get("fail") or 0) + (summary.get("error") or 0)
                if failed:
                    yield make(c, crd, obj, "CR-POLICY-REPORT", f"{failed} policy results have failed.",
                               ["summary: " + ", ".join(f"{k} {v}" for k, v in summary.items())])
                continue
            if crd["metadata"]["name"] in OWN_CHECK or wants_rest(obj):
                continue
            problems = read_conditions(c, obj)
            if not problems and not any(isinstance(x, dict) and x.get("type") == "Ready" and x.get("status") == "True"
                                        for x in ((status or {}).get("conditions") or [])):
                problems = read_states(c, obj)
            if problems:
                problems.sort(key=lambda p: -p[0])
                texts, special = [t for _, t in problems[:6]], special_id(crd)
                evidence = texts + (extra(c, obj, special) if special else [])
                found_hints = hints([*evidence, *(str(e.get("message")) for e in events_for(c, obj["kind"], meta.get("namespace"), meta["name"])[:3])], meta.get("namespace"), meta["name"])
                yield make(c, crd, obj, special or "CR-UNHEALTHY", f"{obj['kind']} reports: {problems[0][1][:200]}", evidence,
                           severity=problems[0][0], fix=found_hints, depends=depends_on(c, obj, special) if special else [])
                continue
            seen, wanted = (status or {}).get("observedGeneration"), meta.get("generation")
            changed = c.age(obj.get("_specChanged") or meta.get("creationTimestamp"))
            if isinstance(seen, int) and isinstance(wanted, int) and seen < wanted and changed > 5 * SETTLE:
                yield make(c, crd, obj, "CR-NOT-RECONCILED", "The operator has not worked on the last change.",
                           [f"generation: {wanted}, observedGeneration: {seen}", f"last change of the spec: {duration(changed)} ago"])
            elif has_status and not status and obj["kind"] not in WRITES_NO_STATUS and c.age(meta.get("creationTimestamp")) > 5 * SETTLE:
                silent.append(obj)
        if silent:
            # If other objects of the type have a status, the operator works and these were forgotten.
            forgotten = len(silent) < len(found)
            yield Finding("CR-NOT-RECONCILED", "CustomResourceDefinition", None, crd["metadata"]["name"],
                          f"{len(silent)} of {len(found)} objects have no status.",
                          evidence=[f"objects: {short(clean('/'.join(filter(None, (o['metadata'].get('namespace'), o['metadata']['name'])))) for o in silent)}",
                                    "Other objects of this type have a status, so the operator works in general." if forgotten else
                                    "No object of this type has a status, so the operator probably does not run, or it never writes one."],
                          affected=[object_key(o) for o in silent], severity=None if forgotten else Severity.LOW,
                          variables={"ns": silent[0]["metadata"].get("namespace"), "name": silent[0]["metadata"]["name"], "kind": crd["metadata"]["name"]})


def inventory(c, findings) -> list:
    """What was found and looked at, one line for each CRD."""
    errors = c.meta.get("customResourceErrors") or {}
    bad = {}
    for finding in findings:
        if finding.knowledge.area == "CR" or finding.id == "NET-GATEWAY":
            bad.setdefault(finding.kind, set()).update({finding.key} if finding.kind != "CustomResourceDefinition" else finding.affected)
    problem_keys = set().union(*bad.values()) if bad else set()
    rows = []
    for crd in sorted(c.list("customresourcedefinitions"), key=lambda x: (x["spec"]["group"], x["metadata"]["name"])):
        name, spec = crd["metadata"]["name"], crd["spec"]
        found = objects_of(c, crd)
        rows.append({"crd": name, "kind": spec["names"]["kind"], "group": spec["group"], "scope": spec["scope"],
                     "version": (c.meta.get("customResourceVersions") or {}).get(name, ""), "objects": len(found),
                     "withProblems": sum(object_key(o) in problem_keys for o in found), "error": errors.get(name, "")})
    return rows
