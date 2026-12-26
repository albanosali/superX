"""Turns a Cluster and its Report into what the dashboard shows: menus, tables, object pages and relations."""

from __future__ import annotations

import yaml

from .checks.config import references
from .history import fingerprint, score
from .models import Severity, key
from .paths import FOCUS, Paths
from .util import condition, controller_of, events_for, human, is_finished, is_ready, labels, matches, node_usage, quantity, workload_of


# ------------------------------------------------------------------ cell helpers
def spec(o):
    return o.get("spec") or {}


def status(o):
    return o.get("status") or {}


def join(items):
    return ", ".join(str(i) for i in items if i not in (None, ""))


def ratio(have, want):
    return f"{have or 0}/{want or 0}"


def selector_text(selector):
    return join(f"{k}={v}" for k, v in (selector or {}).items())


def pod_state(pod) -> str:
    """The word that `kubectl get pods` shows."""
    if pod["metadata"].get("deletionTimestamp"):
        return "Terminating"
    st = status(pod)
    for prefix, group in (("Init:", "initContainerStatuses"), ("", "containerStatuses")):
        for item in st.get(group) or []:
            state = item.get("state") or {}
            if (state.get("waiting") or {}).get("reason") not in (None, "PodInitializing"):
                return prefix + state["waiting"]["reason"]
            ended = state.get("terminated") or {}
            if ended and (ended.get("exitCode") or not prefix) and st.get("phase") != "Succeeded":
                return prefix + (ended.get("reason") or f"ExitCode:{ended.get('exitCode')}")
    return st.get("reason") or st.get("phase") or "Unknown"


def pod_tone(pod) -> str:
    """Color of a Pod without an issue. Green is only for Pods that work."""
    return "done" if is_finished(pod) else "ok" if is_ready(pod) else "wait"


def pod_ready(pod):
    states = status(pod).get("containerStatuses") or []
    return ratio(sum(bool(s.get("ready")) for s in states), len(spec(pod).get("containers") or []))


def restarts(pod):
    return sum(s.get("restartCount", 0) for s in status(pod).get("containerStatuses") or [])


def node_state(node):
    word = {"True": "Ready", "False": "NotReady"}.get(condition(node, "Ready").get("status"), "Unknown")
    return word + (", cordoned" if spec(node).get("unschedulable") else "")


def node_share(c, node, resource):
    total = quantity((status(node).get("allocatable") or {}).get(resource))
    used = node_usage(c).get(node["metadata"]["name"], {}).get(resource, 0)
    if resource == "pods":
        return {"text": f"{used:g} of {total:g}", "share": used / total if total else 0}
    return {"text": f"{human(resource, used)} of {human(resource, total)}", "share": used / total if total else 0}


def roles_of(node):
    return join(k.split("/")[1] for k in labels(node) if k.startswith("node-role.kubernetes.io/")) or "worker"


def ports(service):
    return join(f"{p['port']}→{p.get('targetPort', p['port'])}/{p.get('protocol', 'TCP')}" for p in spec(service).get("ports") or [])


def endpoints(piece):
    ready = [e for e in piece.get("endpoints") or [] if (e.get("conditions") or {}).get("ready", True)]
    return ratio(len(ready), len(piece.get("endpoints") or []))


def external(service):
    return join(i.get("ip") or i.get("hostname") for i in (status(service).get("loadBalancer") or {}).get("ingress") or []) or \
        ("pending" if spec(service).get("type") == "LoadBalancer" else "")


def summary_condition(obj):
    """The most telling words in the status of a custom resource."""
    st = status(obj)
    found = st.get("conditions") if isinstance(st.get("conditions"), list) else []
    for name in ("Ready", "Available", "Healthy", "Synced", "Accepted", "Established"):
        for item in found:
            if isinstance(item, dict) and item.get("type") == name:
                return f"{name}: {item.get('status')}" + (f" ({item['reason']})" if item.get("reason") else "")
    for name in ("phase", "state", "status"):
        if isinstance(st.get(name), str):
            return st[name]
    for name in ("health", "sync"):
        if isinstance(st.get(name), dict) and isinstance(st[name].get("status"), str):
            return st[name]["status"]
    return "no status" if not st else ""


def subjects(binding):
    return join(f"{s['kind']} {s.get('namespace', '') + '/' if s.get('namespace') else ''}{s['name']}" for s in binding.get("subjects") or [])


def rules_text(role):
    return f"{len(role.get('rules') or [])} rules"


# resource -> (group, label, kind, [(column, function(cluster, object))])
TABLES = {
    "nodes": ("Cluster", "Nodes", "Node", [
        ("Status", lambda c, o: node_state(o)), ("Roles", lambda c, o: roles_of(o)),
        ("Version", lambda c, o: (status(o).get("nodeInfo") or {}).get("kubeletVersion")),
        ("CPU requested", lambda c, o: node_share(c, o, "cpu")), ("Memory requested", lambda c, o: node_share(c, o, "memory")),
        ("Pods", lambda c, o: node_share(c, o, "pods"))]),
    "namespaces": ("Cluster", "Namespaces", "Namespace", [
        ("Phase", lambda c, o: status(o).get("phase")),
        ("Pods", lambda c, o: sum(p["metadata"].get("namespace") == o["metadata"]["name"] for p in c.list("pods"))),
        ("Pod security", lambda c, o: labels(o).get("pod-security.kubernetes.io/enforce", ""))]),
    "events": ("Cluster", "Events", "Event", [
        ("Type", lambda c, o: o.get("type")), ("Reason", lambda c, o: o.get("reason")),
        ("Object", lambda c, o: f"{(o.get('involvedObject') or {}).get('kind')} {(o.get('involvedObject') or {}).get('name')}"),
        ("Message", lambda c, o: o.get("message"))]),
    "leases": ("Cluster", "Leases", "Lease", [
        ("Holder", lambda c, o: spec(o).get("holderIdentity")), ("Renewed", lambda c, o: {"time": spec(o).get("renewTime")})]),
    "apiservices": ("Cluster", "API services", "APIService", [
        ("Service", lambda c, o: join([(spec(o).get("service") or {}).get("name")]) or "built in"),
        ("Available", lambda c, o: condition(o, "Available").get("status"))]),
    "priorityclasses": ("Cluster", "Priority classes", "PriorityClass", [("Value", lambda c, o: o.get("value")), ("Default", lambda c, o: o.get("globalDefault"))]),
    "pods": ("Workloads", "Pods", "Pod", [
        ("Status", lambda c, o: pod_state(o)), ("Ready", lambda c, o: pod_ready(o)), ("Restarts", lambda c, o: restarts(o)),
        ("Node", lambda c, o: spec(o).get("nodeName")), ("IP", lambda c, o: status(o).get("podIP"))]),
    "deployments": ("Workloads", "Deployments", "Deployment", [
        ("Available", lambda c, o: ratio(status(o).get("availableReplicas"), spec(o).get("replicas"))),
        ("Updated", lambda c, o: status(o).get("updatedReplicas", 0)), ("Images", lambda c, o: images(o))]),
    "statefulsets": ("Workloads", "StatefulSets", "StatefulSet", [
        ("Ready", lambda c, o: ratio(status(o).get("readyReplicas"), spec(o).get("replicas"))), ("Images", lambda c, o: images(o))]),
    "daemonsets": ("Workloads", "DaemonSets", "DaemonSet", [
        ("Available", lambda c, o: ratio(status(o).get("numberAvailable"), status(o).get("desiredNumberScheduled"))), ("Images", lambda c, o: images(o))]),
    "replicasets": ("Workloads", "ReplicaSets", "ReplicaSet", [
        ("Ready", lambda c, o: ratio(status(o).get("readyReplicas"), spec(o).get("replicas"))), ("Owner", lambda c, o: owner_text(o))]),
    "jobs": ("Workloads", "Jobs", "Job", [
        ("Succeeded", lambda c, o: ratio(status(o).get("succeeded"), spec(o).get("completions", 1))), ("Failed", lambda c, o: status(o).get("failed", 0)),
        ("Owner", lambda c, o: owner_text(o))]),
    "cronjobs": ("Workloads", "CronJobs", "CronJob", [
        ("Schedule", lambda c, o: spec(o).get("schedule")), ("Suspended", lambda c, o: spec(o).get("suspend", False)),
        ("Last run", lambda c, o: {"time": status(o).get("lastScheduleTime")})]),
    "horizontalpodautoscalers": ("Workloads", "Autoscalers", "HorizontalPodAutoscaler", [
        ("Target", lambda c, o: f"{spec(o)['scaleTargetRef']['kind']} {spec(o)['scaleTargetRef']['name']}"),
        ("Replicas", lambda c, o: f"{status(o).get('currentReplicas', 0)} (min {spec(o).get('minReplicas', 1)}, max {spec(o).get('maxReplicas')})")]),
    "poddisruptionbudgets": ("Workloads", "Disruption budgets", "PodDisruptionBudget", [
        ("Healthy", lambda c, o: ratio(status(o).get("currentHealthy"), status(o).get("expectedPods"))),
        ("Evictions allowed", lambda c, o: status(o).get("disruptionsAllowed", 0))]),
    "services": ("Network", "Services", "Service", [
        ("Type", lambda c, o: spec(o).get("type")), ("Cluster IP", lambda c, o: spec(o).get("clusterIP")),
        ("External", lambda c, o: external(o)), ("Ports", lambda c, o: ports(o)), ("Selector", lambda c, o: selector_text(spec(o).get("selector")))]),
    "endpointslices": ("Network", "Endpoint slices", "EndpointSlice", [
        ("Service", lambda c, o: labels(o).get("kubernetes.io/service-name")), ("Ready", lambda c, o: endpoints(o))]),
    "ingresses": ("Network", "Ingresses", "Ingress", [
        ("Class", lambda c, o: spec(o).get("ingressClassName")), ("Hosts", lambda c, o: join(r.get("host", "*") for r in spec(o).get("rules") or []))]),
    "ingressclasses": ("Network", "Ingress classes", "IngressClass", [("Controller", lambda c, o: spec(o).get("controller"))]),
    "networkpolicies": ("Network", "Network policies", "NetworkPolicy", [
        ("Pods", lambda c, o: selector_text((spec(o).get("podSelector") or {}).get("matchLabels")) or "all in the namespace"),
        ("Types", lambda c, o: join(spec(o).get("policyTypes") or []))]),
    "gatewayclasses": ("Network", "Gateway classes", "GatewayClass", [("Controller", lambda c, o: spec(o).get("controllerName"))]),
    "gateways": ("Network", "Gateways", "Gateway", [
        ("Class", lambda c, o: spec(o).get("gatewayClassName")), ("Programmed", lambda c, o: condition(o, "Programmed").get("status")),
        ("Listeners", lambda c, o: join(f"{x['name']}:{x['port']}" for x in spec(o).get("listeners") or []))]),
    "httproutes": ("Network", "HTTP routes", "HTTPRoute", [
        ("Hosts", lambda c, o: join(spec(o).get("hostnames") or [])), ("Gateways", lambda c, o: join(p.get("name") for p in spec(o).get("parentRefs") or []))]),
    "openshiftroutes": ("Network", "OpenShift routes", "Route", [
        ("Host", lambda c, o: spec(o).get("host")), ("Service", lambda c, o: (spec(o).get("to") or {}).get("name"))]),
    "persistentvolumeclaims": ("Storage", "Volume claims", "PersistentVolumeClaim", [
        ("Phase", lambda c, o: status(o).get("phase")), ("Size", lambda c, o: ((spec(o).get("resources") or {}).get("requests") or {}).get("storage")),
        ("Class", lambda c, o: spec(o).get("storageClassName")), ("Volume", lambda c, o: spec(o).get("volumeName"))]),
    "persistentvolumes": ("Storage", "Volumes", "PersistentVolume", [
        ("Phase", lambda c, o: status(o).get("phase")), ("Size", lambda c, o: (spec(o).get("capacity") or {}).get("storage")),
        ("Claim", lambda c, o: join([(spec(o).get("claimRef") or {}).get("name")])), ("Reclaim", lambda c, o: spec(o).get("persistentVolumeReclaimPolicy"))]),
    "storageclasses": ("Storage", "Storage classes", "StorageClass", [
        ("Provisioner", lambda c, o: o.get("provisioner")), ("Binding", lambda c, o: o.get("volumeBindingMode")),
        ("Default", lambda c, o: (o["metadata"].get("annotations") or {}).get("storageclass.kubernetes.io/is-default-class") == "true")]),
    "volumeattachments": ("Storage", "Volume attachments", "VolumeAttachment", [
        ("Node", lambda c, o: spec(o).get("nodeName")), ("Attached", lambda c, o: status(o).get("attached"))]),
    "csidrivers": ("Storage", "CSI drivers", "CSIDriver", [("Attach required", lambda c, o: spec(o).get("attachRequired"))]),
    "configmaps": ("Configuration", "ConfigMaps", "ConfigMap", []),
    "secrets": ("Configuration", "Secrets", "Secret", []),
    "resourcequotas": ("Configuration", "Quotas", "ResourceQuota", [
        ("Used", lambda c, o: join(f"{k} {(status(o).get('used') or {}).get(k)}/{v}" for k, v in (status(o).get("hard") or {}).items()))]),
    "limitranges": ("Configuration", "Limit ranges", "LimitRange", [("Limits", lambda c, o: join(x.get("type") for x in spec(o).get("limits") or []))]),
    "serviceaccounts": ("Access", "Service accounts", "ServiceAccount", []),
    "clusterroles": ("Access", "Cluster roles", "ClusterRole", [("Rules", lambda c, o: rules_text(o))]),
    "roles": ("Access", "Roles", "Role", [("Rules", lambda c, o: rules_text(o))]),
    "clusterrolebindings": ("Access", "Cluster role bindings", "ClusterRoleBinding", [
        ("Role", lambda c, o: o["roleRef"]["name"]), ("Subjects", lambda c, o: subjects(o))]),
    "rolebindings": ("Access", "Role bindings", "RoleBinding", [
        ("Role", lambda c, o: f"{o['roleRef']['kind']} {o['roleRef']['name']}"), ("Subjects", lambda c, o: subjects(o))]),
    "certificatesigningrequests": ("Access", "Certificate requests", "CertificateSigningRequest", [
        ("Requested by", lambda c, o: spec(o).get("username")), ("Signer", lambda c, o: spec(o).get("signerName")),
        ("Decision", lambda c, o: join(x["type"] for x in status(o).get("conditions") or []) or "Pending")]),
    "validatingwebhookconfigurations": ("Access", "Validating webhooks", "ValidatingWebhookConfiguration", [
        ("Webhooks", lambda c, o: join(x["name"] for x in o.get("webhooks") or []))]),
    "mutatingwebhookconfigurations": ("Access", "Mutating webhooks", "MutatingWebhookConfiguration", [
        ("Webhooks", lambda c, o: join(x["name"] for x in o.get("webhooks") or []))]),
    "customresourcedefinitions": ("Custom resources", "All CRDs", "CustomResourceDefinition", [
        ("Kind", lambda c, o: o["spec"]["names"]["kind"]), ("Group", lambda c, o: o["spec"]["group"]), ("Scope", lambda c, o: o["spec"]["scope"]),
        ("Versions", lambda c, o: join(v["name"] for v in o["spec"]["versions"] if v.get("served"))),
        ("Objects", lambda c, o: sum(x["_crd"] == o["metadata"]["name"] for x in c.list("customresources")))]),
}
CUSTOM_COLUMNS = [("Status", lambda c, o: summary_condition(o))]
GROUPS = ("Cluster", "Workloads", "Network", "Storage", "Configuration", "Access", "Custom resources")


def images(obj):
    return join(x.get("image") for x in ((spec(obj).get("template") or {}).get("spec") or {}).get("containers") or [])


def owner_text(obj):
    owner = controller_of(obj)
    return " ".join(owner) if owner else ""


class View:
    """Everything the dashboard needs from one scan. It is built once and then only read."""

    def __init__(self, cluster, report, first_seen=None):
        self.c, self.report = cluster, report
        self.score = score(report.findings)
        self.findings = []
        first_seen = first_seen or {}
        self.refs = {}      # ref -> object
        self.by_key = {}    # Kind/ns/name -> ref
        self.by_uid = {}
        self._collect()
        self.problems = {}  # ref -> indexes of the findings about this object
        for index, finding in enumerate(report.findings):
            item = finding.to_dict()
            mark = fingerprint(finding)
            item.update(index=index, fingerprint=mark, firstSeen=first_seen.get(mark), ref=self.ref_of(finding.key),
                        logFrom=list(finding.log_from) if finding.log_from else None,
                        affectedRefs=[r for r in map(self.ref_of, finding.affected) if r],
                        causedBy=[{**x, "ref": self.target_ref(x["target"])} for x in item["causedBy"]])
            self.findings.append(item)
            for ref in {self.ref_of(k) for k in finding.keys()} - {None}:
                self.problems.setdefault(ref, []).append(index)
        self._paths = None
        self.links = {}     # ref -> [(relation, other ref)]
        self._relate()

    # -- index ----------------------------------------------------------------
    def _collect(self):
        for resource, (_, _, kind, _) in TABLES.items():
            for obj in self.c.list(resource):
                self._add(resource, kind, obj)
        for obj in self.c.list("customresources"):
            self._add(f"cr:{obj['_crd']}", obj["kind"], obj)

    def _add(self, resource, kind, obj):
        meta = obj["metadata"]
        ref = f"{resource}/{meta.get('namespace') or ''}/{meta['name']}"
        self.refs[ref] = obj
        self.by_key.setdefault(key(kind, meta.get("namespace"), meta["name"]), ref)
        if meta.get("uid"):
            self.by_uid[meta["uid"]] = ref

    def ref_of(self, object_key):
        kind, _, name = object_key.split("/", 2)
        return self.by_key.get(key(kind, None, name) if kind == "Namespace" else object_key)

    def target_ref(self, target):
        kind, _, rest = target.partition(" ")
        ns, _, name = rest.rpartition("/")
        return self.ref_of(key(kind, ns, name))

    def severity(self, ref):
        found = [self.report.findings[i].severity for i in self.problems.get(ref, [])]
        return str(max(found)) if found else None

    def kind_of(self, ref):
        resource = ref.split("/", 1)[0]
        return TABLES[resource][2] if resource in TABLES else self.refs[ref]["kind"]

    def card(self, ref):
        resource, ns, name = ref.split("/", 2)
        return {"ref": ref, "kind": self.kind_of(ref), "ns": ns, "name": name, "sev": self.severity(ref)}

    @staticmethod
    def pod_word(pod):
        return pod_state(pod) if pod else "unknown"

    @property
    def paths(self):
        """The traffic paths. They are built when somebody opens them for the first time."""
        if self._paths is None:
            self._paths = Paths(self)
        return self._paths

    # -- relations ------------------------------------------------------------
    def _link(self, source, relation, target, back):
        if source and target and source != target and target in self.refs and source in self.refs:
            for a, name, b in ((source, relation, target), (target, back, source)):
                entries = self.links.setdefault(a, [])
                if (name, b) not in entries:
                    entries.append((name, b))

    def _relate(self):
        c = self.c
        pods = {}
        for pod in c.list("pods"):
            pods.setdefault(pod["metadata"].get("namespace"), []).append(pod)
        for ref, obj in self.refs.items():
            for owner in obj["metadata"].get("ownerReferences") or []:
                self._link(self.by_uid.get(owner.get("uid")), "Created", ref, "Created by")

        def at(kind, ns, name):
            return self.by_key.get(key(kind, ns, name))
        for pod in c.list("pods"):
            ns, ref = pod["metadata"].get("namespace"), at("Pod", pod["metadata"].get("namespace"), pod["metadata"]["name"])
            self._link(ref, "Runs on", at("Node", None, spec(pod).get("nodeName") or ""), "Runs")
            for kind, name, _ in references(pod["spec"]):
                self._link(ref, "Uses", at(kind, ns, name or ""), "Used by")
        for resource, kind in (("services", "Service"), ("networkpolicies", "NetworkPolicy"), ("poddisruptionbudgets", "PodDisruptionBudget")):
            for obj in c.list(resource):
                ns = obj["metadata"].get("namespace")
                wanted = {"matchLabels": spec(obj)["selector"]} if resource == "services" and spec(obj).get("selector") else None if resource == "services" \
                    else spec(obj).get("podSelector") if resource == "networkpolicies" else spec(obj).get("selector")
                for pod in pods.get(ns, []):
                    if wanted is not None and not is_finished(pod) and matches(wanted, labels(pod)):
                        self._link(at(kind, ns, obj["metadata"]["name"]), "Selects", at("Pod", ns, pod["metadata"]["name"]), "Selected by")
        for obj in c.list("ingresses"):
            ns, me = obj["metadata"].get("namespace"), at("Ingress", obj["metadata"].get("namespace"), obj["metadata"]["name"])
            backends = [spec(obj).get("defaultBackend")] + [p["backend"] for r in spec(obj).get("rules") or [] for p in (r.get("http") or {}).get("paths") or []]
            for backend in filter(None, backends):
                self._link(me, "Sends traffic to", at("Service", ns, (backend.get("service") or {}).get("name", "")), "Gets traffic from")
        for obj in c.list("httproutes"):
            ns, me = obj["metadata"].get("namespace"), at("HTTPRoute", obj["metadata"].get("namespace"), obj["metadata"]["name"])
            for parent in spec(obj).get("parentRefs") or []:
                self._link(at("Gateway", parent.get("namespace") or ns, parent.get("name", "")), "Sends traffic to", me, "Gets traffic from")
            for rule in spec(obj).get("rules") or []:
                for backend in rule.get("backendRefs") or []:
                    self._link(me, "Sends traffic to", at("Service", backend.get("namespace") or ns, backend.get("name", "")), "Gets traffic from")
        for obj in c.list("customresources"):
            data, ns, me = obj.get("_routing"), obj["metadata"].get("namespace"), self.by_uid.get(obj["metadata"].get("uid"))
            for rule in (data or {}).get("rules") or []:
                for backend in rule["backends"]:
                    self._link(me, "Sends traffic to", at(backend["kind"], backend.get("ns") or ns, backend["name"]), "Gets traffic from")
        for obj in c.list("persistentvolumeclaims"):
            me = at("PersistentVolumeClaim", obj["metadata"].get("namespace"), obj["metadata"]["name"])
            self._link(me, "Bound to", at("PersistentVolume", None, spec(obj).get("volumeName") or ""), "Bound to")
            self._link(me, "Storage class", at("StorageClass", None, spec(obj).get("storageClassName") or ""), "Used by")
        for obj in c.list("horizontalpodautoscalers"):
            target, ns = spec(obj).get("scaleTargetRef") or {}, obj["metadata"].get("namespace")
            self._link(at("HorizontalPodAutoscaler", ns, obj["metadata"]["name"]), "Scales", at(target.get("kind", ""), ns, target.get("name", "")), "Scaled by")
        for resource, kind in (("rolebindings", "RoleBinding"), ("clusterrolebindings", "ClusterRoleBinding")):
            for obj in c.list(resource):
                ns = obj["metadata"].get("namespace")
                me = at(kind, ns, obj["metadata"]["name"])
                role = obj["roleRef"]
                self._link(me, "Grants", at(role["kind"], ns if role["kind"] == "Role" else None, role["name"]), "Granted by")
                for subject in obj.get("subjects") or []:
                    if subject["kind"] == "ServiceAccount":
                        self._link(me, "Gives rights to", at("ServiceAccount", subject.get("namespace"), subject["name"]), "Gets rights from")
        for obj in c.list("customresources"):
            self._link(at("CustomResourceDefinition", None, obj["_crd"]), "Defines", self.by_uid.get(obj["metadata"].get("uid")), "Defined by")

    # -- menus and tables -----------------------------------------------------
    def menus(self) -> list:
        """All menus with the number of objects and the worst problem."""
        worst, bad = {}, {}
        for ref, indexes in self.problems.items():
            resource = ref.split("/", 1)[0]
            top = max(self.report.findings[i].severity for i in indexes)
            worst[resource] = max(worst.get(resource, Severity.INFO), top)
            bad[resource] = bad.get(resource, 0) + (top >= Severity.MEDIUM)
        counts = {}
        for ref in self.refs:
            resource = ref.split("/", 1)[0]
            counts[resource] = counts.get(resource, 0) + 1

        def entry(resource, label):
            return {"id": resource, "label": label, "count": counts.get(resource, 0), "bad": bad.get(resource, 0),
                    "worst": str(worst[resource]) if resource in worst else None,
                    "error": self.report.unreadable.get(resource) or (self.c.meta.get("customResourceErrors") or {}).get(resource[3:])}
        out = []
        for group in GROUPS:
            items = [entry(r, t[1]) for r, t in TABLES.items() if t[0] == group and (self.c.has(r) or r in self.report.unreadable)]
            if group == "Custom resources":
                crds = sorted(self.c.list("customresourcedefinitions"), key=lambda x: (x["spec"]["names"]["kind"], x["spec"]["group"]))
                for crd in crds:
                    items.append({**entry(f"cr:{crd['metadata']['name']}", crd["spec"]["names"]["kind"]), "hint": crd["spec"]["group"]})
            if items:
                out.append({"group": group, "items": items})
        return out

    def table(self, resource: str):
        if resource in TABLES:
            _, label, kind, columns = TABLES[resource]
            objects = self.c.list(resource)
        elif resource.startswith("cr:"):
            crd = self.c.get("customresourcedefinitions", None, resource[3:])
            if not crd:
                return None
            label, kind, columns = crd["spec"]["names"]["kind"], crd["spec"]["names"]["kind"], CUSTOM_COLUMNS
            objects = [o for o in self.c.list("customresources") if o["_crd"] == resource[3:]]
        else:
            return None
        rows = []
        for obj in objects:
            meta = obj["metadata"]
            ref = f"{resource}/{meta.get('namespace') or ''}/{meta['name']}"
            cells = []
            for _, function in columns:
                try:
                    value = function(self.c, obj)
                except (KeyError, TypeError, AttributeError):
                    value = None  # one strange object must not break the whole table
                cells.append("" if value is None else "yes" if value is True else "no" if value is False else value)
            rows.append({"ref": ref, "ns": meta.get("namespace") or "", "name": meta["name"], "sev": self.severity(ref),
                         "issues": len(self.problems.get(ref, [])), "created": event_stamp(obj) if resource == "events" else meta.get("creationTimestamp"),
                         "cells": cells, **({"tone": pod_tone(obj)} if resource == "pods" else {})})
        return {"id": resource, "label": label, "kind": kind, "columns": [name for name, _ in columns], "rows": rows,
                "error": self.report.unreadable.get(resource) or (self.c.meta.get("customResourceErrors") or {}).get(resource[3:]),
                "metadataOnly": resource in ("configmaps", "secrets")}

    # -- one object -----------------------------------------------------------
    def detail(self, ref: str):
        obj = self.refs.get(ref)
        if obj is None:
            return None
        meta, st, kind = obj["metadata"], status(obj), self.kind_of(ref)
        containers = []
        if kind == "Pod":
            for group, states in (("initContainers", "initContainerStatuses"), ("containers", "containerStatuses")):
                by_name = {s["name"]: s for s in st.get(states) or []}
                for box in spec(obj).get(group) or []:
                    state = by_name.get(box["name"], {})
                    now = state.get("state") or {}
                    word = next(iter(now), "waiting")
                    more = now.get(word) or {}
                    last = (state.get("lastState") or {}).get("terminated") or {}
                    containers.append({
                        "name": box["name"], "init": group == "initContainers", "image": box.get("image"), "state": more.get("reason") or word.capitalize(),
                        "ok": word == "running" or more.get("reason") == "Completed", "ready": bool(state.get("ready")), "restarts": state.get("restartCount", 0),
                        "last": f"exit code {last.get('exitCode')} ({last.get('reason')})" if last else "", "resources": box.get("resources") or {}})
        conditions = [x for x in st.get("conditions") or [] if isinstance(x, dict)] if isinstance(st.get("conditions"), list) else []
        table = TABLES.get(ref.split("/", 1)[0])
        facts = []
        for name, function in table[3] if table else CUSTOM_COLUMNS:
            try:
                value = function(self.c, obj)
            except (KeyError, TypeError, AttributeError):
                value = None
            if value not in (None, "", []):
                facts.append([name, "yes" if value is True else "no" if value is False else value])
        events = [{"type": e.get("type"), "reason": e.get("reason"), "message": e.get("message"), "count": e.get("count") or 1, "time": event_stamp(e)}
                  for e in events_for(self.c, kind, meta.get("namespace"), meta["name"])[:40]]
        related = {}
        for relation, other in self.links.get(ref, []):
            related.setdefault(relation, []).append(self.card(other))
        for cards in related.values():
            cards.sort(key=lambda x: (x["sev"] is None, x["kind"], x["name"]))
        plain = {k: v for k, v in obj.items() if not k.startswith("_")}
        note = "The spec of custom resources is not kept, because it can contain passwords." if ref.startswith("cr:") else \
            "Only names and labels are read, never the content." if ref.split("/")[0] in ("secrets", "configmaps") else \
            "Values of environment variables are hidden." if kind in ("Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob") else ""
        return {**self.card(ref), "resource": ref.split("/", 1)[0], "created": meta.get("creationTimestamp"), "deleted": meta.get("deletionTimestamp"),
                "labels": meta.get("labels") or {}, "facts": facts, "conditions": conditions, "containers": containers, "events": events,
                "related": [{"relation": r, "total": len(x), "items": x[:60]} for r, x in related.items()],
                "findings": self.problems.get(ref, []), "hasPath": ref.split("/", 1)[0] in FOCUS or ref in self.paths.by_ref and not ref.startswith("pods/"), "note": note, "yaml": yaml.safe_dump(plain, sort_keys=False, allow_unicode=True, width=110)}

    # -- pictures -------------------------------------------------------------
    def fleet(self) -> dict:
        """All Pods, grouped by node."""
        nodes = [{**self.card(f"nodes//{n['metadata']['name']}"), "state": node_state(n), "roles": roles_of(n),
                  "cpu": node_share(self.c, n, "cpu")["share"], "memory": node_share(self.c, n, "memory")["share"]} for n in self.c.list("nodes")]
        out = []
        for pod in self.c.list("pods"):
            meta = pod["metadata"]
            ref = f"pods/{meta.get('namespace')}/{meta['name']}"
            owner_kind, owner = workload_of(self.c, pod)
            sev = self.severity(ref)
            owner_ref = self.by_key.get(key(owner_kind, meta.get("namespace"), owner))
            out.append({"ref": ref, "ns": meta.get("namespace"), "name": meta["name"], "node": spec(pod).get("nodeName") or "", "state": pod_state(pod),
                        "sev": sev, "tone": pod_tone(pod), "owner": f"{owner_kind} {owner}", "ownerRef": owner_ref})
        return {"nodes": nodes, "pods": out}

    def map(self, namespace: str) -> dict:
        """How traffic reaches the workloads of one namespace, and what they store."""
        columns = {"entry": [], "service": [], "workload": [], "storage": []}
        place, edges = {}, set()

        def put(column, ref, **more):
            if ref and ref not in place:
                place[ref] = column
                columns[column].append({**self.card(ref), **more})
        workloads = {}
        for pod in self.c.list("pods"):
            if pod["metadata"].get("namespace") != namespace:
                continue
            kind, name = workload_of(self.c, pod)
            ref = self.by_key.get(key(kind, namespace, name)) or f"pods/{namespace}/{pod['metadata']['name']}"
            workloads.setdefault(ref, []).append(pod)
        for resource in ("deployments", "statefulsets", "daemonsets", "jobs"):
            for obj in self.c.list(resource):
                owner = controller_of(obj)
                if obj["metadata"].get("namespace") == namespace and not (resource == "jobs" and owner):
                    workloads.setdefault(f"{resource}/{namespace}/{obj['metadata']['name']}", [])
        owner_of = {f"pods/{namespace}/{p['metadata']['name']}": ref for ref, pods in workloads.items() for p in pods}
        for ref, pods in sorted(workloads.items()):
            put("workload", ref, pods=[{"ref": f"pods/{namespace}/{p['metadata']['name']}", "name": p["metadata"]["name"], "state": pod_state(p),
                                        "sev": self.severity(f"pods/{namespace}/{p['metadata']['name']}"), "tone": pod_tone(p)} for p in pods])
            for pod in pods:
                for relation, other in self.links.get(f"pods/{namespace}/{pod['metadata']['name']}", []):
                    if relation == "Uses" and other.startswith("persistentvolumeclaims/"):
                        put("storage", other)
                        edges.add((ref, other))
        for obj in self.c.list("services"):
            if obj["metadata"].get("namespace") != namespace:
                continue
            ref = f"services/{namespace}/{obj['metadata']['name']}"
            put("service", ref, text=ports(obj))
            for relation, other in self.links.get(ref, []):
                if relation == "Selects":
                    if other in owner_of:
                        edges.add((ref, owner_of[other]))
        for resource in ("ingresses", "httproutes", "gateways"):
            for obj in self.c.list(resource):
                if obj["metadata"].get("namespace") == namespace:
                    ref = f"{resource}/{namespace}/{obj['metadata']['name']}"
                    put("entry", ref)
                    for relation, other in self.links.get(ref, []):
                        if relation == "Sends traffic to" and other.startswith("services/"):
                            edges.add((ref, other))
        for obj in self.c.list("persistentvolumeclaims"):
            if obj["metadata"].get("namespace") == namespace:
                put("storage", f"persistentvolumeclaims/{namespace}/{obj['metadata']['name']}")
        return {"namespace": namespace, "columns": columns, "edges": sorted(e for e in edges if e[0] in place and e[1] in place)}

    def search(self, text: str, limit: int = 40) -> list:
        words = text.lower().split()
        found = []
        for ref in self.refs:
            if ref.startswith("events/"):
                continue
            card = self.card(ref)
            hay = f"{card['kind']} {card['ns']} {card['name']}".lower()
            if words and all(w in hay for w in words):
                found.append((not card["name"].lower().startswith(words[-1]), card["sev"] is None, len(card["name"]), card["name"], ref))
        return [self.card(x[-1]) for x in sorted(found)[:limit]]


def event_stamp(event):
    from .util import event_time
    return event_time(event)
