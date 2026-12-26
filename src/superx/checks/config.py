from __future__ import annotations

from ..models import Finding, Severity, key
from ..util import condition, duration, event_time, events_for, is_ready, quantity, short, similar
from . import check

TEMPLATES = (("deployments", "Deployment"), ("statefulsets", "StatefulSet"), ("daemonsets", "DaemonSet"),
             ("jobs", "Job"), ("cronjobs", "CronJob"), ("pods", "Pod"))
STORES = {"ConfigMap": "configmaps", "Secret": "secrets", "PersistentVolumeClaim": "persistentvolumeclaims",
          "ServiceAccount": "serviceaccounts"}


def references(spec):
    """All (kind, name, where) that a Pod spec needs. Optional references are left out."""
    for volume in spec.get("volumes") or []:
        where = f"volume {volume['name']}"
        sources = [volume, *((volume.get("projected") or {}).get("sources") or [])]
        for source in sources:
            for field, kind, attribute in (("configMap", "ConfigMap", "name"), ("secret", "Secret", None),
                                           ("persistentVolumeClaim", "PersistentVolumeClaim", "claimName")):
                ref = source.get(field)
                if ref and not ref.get("optional"):
                    yield kind, ref.get(attribute) if attribute else ref.get("secretName") or ref.get("name"), where
    for container in [*(spec.get("initContainers") or []), *(spec.get("containers") or [])]:
        where = f"container {container['name']}"
        for source in container.get("envFrom") or []:
            for field, kind in (("configMapRef", "ConfigMap"), ("secretRef", "Secret")):
                if source.get(field) and not source[field].get("optional"):
                    yield kind, source[field].get("name"), f"{where} envFrom"
        for env in container.get("env") or []:
            for field, kind in (("configMapKeyRef", "ConfigMap"), ("secretKeyRef", "Secret")):
                ref = (env.get("valueFrom") or {}).get(field)
                if ref and not ref.get("optional"):
                    yield kind, ref.get("name"), f"{where} env {env['name']}"
    for ref in spec.get("imagePullSecrets") or []:
        yield "Secret", ref.get("name"), "imagePullSecrets"
    account = spec.get("serviceAccountName")
    if account and account != "default":
        yield "ServiceAccount", account, "serviceAccountName"


@check("CFG-MISSING-REF", needs=["pods"])
def missing_references(c):
    for resource, kind in TEMPLATES:
        for obj in c.list(resource):
            meta, spec = obj["metadata"], obj["spec"]
            ns = meta.get("namespace")
            if meta.get("ownerReferences") or (resource == "jobs" and (condition(obj, "Complete") or condition(obj, "Failed"))):
                continue  # the owner is reported
            if resource == "pods":
                if (obj.get("status") or {}).get("phase") in ("Succeeded", "Failed") or meta.get("deletionTimestamp"):
                    continue
                pod_spec = spec
            elif resource == "cronjobs":
                pod_spec = spec["jobTemplate"]["spec"]["template"]["spec"]
            else:
                pod_spec = spec["template"]["spec"]
            missing = {}
            for ref_kind, name, where in references(pod_spec):
                store = STORES[ref_kind]
                if name and c.has(store) and not c.get(store, ns, name):
                    missing.setdefault((ref_kind, name), []).append(where)
            for (ref_kind, name), where in missing.items():
                names = [o["metadata"]["name"] for o in c.list(STORES[ref_kind]) if o["metadata"].get("namespace") == ns]
                guess = similar(name, names)
                fix = [f"Create the {ref_kind} {name} in the namespace {ns}, or correct the name in {kind} {meta['name']}."]
                if guess:
                    fix.insert(0, f"Did you mean {guess}? It exists in this namespace.")
                yield Finding("CFG-MISSING-REF", kind, ns, meta["name"], f"The {ref_kind} {name} does not exist.",
                              evidence=[f"used in: {short(dict.fromkeys(where))}"], fix=fix, group=f"{ref_kind}/{name}",
                              severity=Severity.LOW if where == ["imagePullSecrets"] else None)


@check("CFG-NS-TERMINATING", needs=["namespaces"])
def namespaces(c):
    for space in c.list("namespaces"):
        deleted = space["metadata"].get("deletionTimestamp")
        if not deleted or c.age(deleted) < 120:
            continue
        reasons = [f"{x['type']}: {x.get('message')}" for x in (space.get("status") or {}).get("conditions") or [] if x.get("status") == "True"]
        yield Finding("CFG-NS-TERMINATING", "Namespace", space["metadata"]["name"], space["metadata"]["name"],
                      f"The namespace has been Terminating for {duration(c.age(deleted))}.", evidence=reasons,
                      depends=[key("APIService", None, a["metadata"]["name"]) for a in c.list("apiservices")
                               if condition(a, "Available").get("status") == "False"])


@check("CFG-QUOTA", needs=["resourcequotas"])
def quotas(c):
    for quota in c.list("resourcequotas"):
        status = quota.get("status") or {}
        full = []
        worst = 0.0
        for name, hard in (status.get("hard") or {}).items():
            limit, used = quantity(hard), quantity((status.get("used") or {}).get(name))
            if limit and used / limit >= 0.9:
                worst = max(worst, used / limit)
                full.append(f"{name}: {status['used'][name]} of {hard} ({used / limit:.0%})")
        if full:
            yield Finding("CFG-QUOTA", "ResourceQuota", quota["metadata"].get("namespace"), quota["metadata"]["name"],
                          "The quota is used up." if worst >= 1 else "The quota is almost used up.", evidence=full)


def leftover_events(c, findings):
    """Warnings about objects that no other finding mentions. Runs after all checks."""
    covered = {k for f in findings for k in f.keys()} | {k for f in findings for k in f.depends}
    groups = {}
    for event in c.list("events"):
        obj = event.get("involvedObject") or {}
        if event.get("type") != "Warning" or not obj.get("name"):
            continue
        ns = obj.get("namespace")
        if key(obj.get("kind", ""), ns, obj["name"]) in covered:
            continue
        groups.setdefault((obj.get("kind", ""), ns, obj["name"]), []).append(event)
    for (kind, ns, name), events in groups.items():
        owner = _owner_key(c, kind, ns, name)
        if owner in covered:
            continue
        newest = events_for(c, kind, ns, name)
        pod = c.get("pods", ns, name) if kind == "Pod" else None
        healthy = bool(pod) and is_ready(pod)
        if healthy and c.age(event_time(max(events, key=event_time))) > 600:
            continue  # old news about a Pod that works
        lines, seen = [], set()
        for event in newest:
            if event.get("type") == "Warning" and event.get("reason") not in seen:
                seen.add(event.get("reason"))
                count = (event.get("series") or {}).get("count") or event.get("count") or 1
                lines.append(f"{event.get('reason')} (x{count}): {event.get('message')}")
        text = f"Warning events: {short(sorted(seen))}." + (" The Pod is Ready now." if healthy else "")
        yield Finding("EVT-WARNING", kind, ns, name, text, evidence=lines[:5], severity=Severity.INFO if healthy else None)


def _owner_key(c, kind, ns, name):
    from ..util import controller_of, workload_of

    if kind == "Pod":
        pod = c.get("pods", ns, name)
        return key(workload_of(c, pod)[0], ns, workload_of(c, pod)[1]) if pod else None
    if kind == "ReplicaSet":
        rs = c.get("replicasets", ns, name)
        parent = controller_of(rs) if rs else None
        return key(parent[0], ns, parent[1]) if parent else None
    return None
