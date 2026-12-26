from __future__ import annotations

import re

from ..cluster import parse_time
from ..models import Finding, Severity, key
from ..util import condition, duration, is_control_plane, is_ready, labels, pod_key
from . import check


@check("CP-READYZ")
def readyz(c):
    status = c.meta.get("readyzStatus")
    if status in (None, 0, 200, 401, 403, 404):
        return
    failed = [line for line in c.meta.get("readyz", []) if line.startswith("[-]")]
    only_hooks = failed and all("poststarthook" in line for line in failed)
    yield Finding("CP-READYZ", "APIServer", None, "readyz", f"/readyz answers with HTTP {status}.",
                  evidence=failed[:8], severity=Severity.MEDIUM if only_hooks else None)


COMPONENT_ROLE = {
    "etcd": "etcd stores all cluster data. Without it the API server cannot answer.",
    "kube-apiserver": "kube-apiserver is the only door to the cluster data.",
    "kube-scheduler": "Without kube-scheduler new Pods stay Pending.",
    "kube-controller-manager": "Without kube-controller-manager nothing is repaired, scaled or rolled out.",
}


@check("CP-COMPONENT", "CP-ETCD-MEMBERS", needs=["pods"])
def components(c):
    etcd = []
    for pod in filter(is_control_plane, c.list("pods")):
        component = labels(pod).get("component", "")
        if component == "etcd":
            etcd.append(pod)
        if is_ready(pod) or c.age(pod["metadata"].get("creationTimestamp")) < 60:
            continue
        evidence = [COMPONENT_ROLE.get(component, "")]
        for status in pod.get("status", {}).get("containerStatuses") or []:
            for phase, detail in (status.get("state") or {}).items():
                evidence.append(f"container {status['name']}: {phase} {detail.get('reason', '')} "
                                f"{detail.get('message', '')}, {status.get('restartCount', 0)} restarts")
        name = pod["metadata"]["name"]
        node = pod["spec"].get("nodeName")
        yield Finding("CP-COMPONENT", "Pod", "kube-system", name, f"{component or name} on node {node} is not ready.",
                      evidence=evidence, depends=[key("Node", None, node)] if node else [],
                      log_from=("kube-system", name, component) if component else None)
    if etcd and len(etcd) % 2 == 0:
        yield Finding("CP-ETCD-MEMBERS", "Etcd", None, "etcd", f"etcd has {len(etcd)} members.",
                      evidence=[f"members: {', '.join(p['metadata']['name'] for p in etcd)}"],
                      severity=Severity.MEDIUM if len(etcd) == 2 else None)


@check("CP-LEASE", needs=["leases"])
def leader_leases(c):
    for name in ("kube-scheduler", "kube-controller-manager"):
        lease = c.get("leases", "kube-system", name)
        if not lease:
            continue  # managed clusters do not always show it
        age = c.age(lease["spec"].get("renewTime"))
        # Not only seconds: the clocks of this computer and of the server can differ.
        limit = max(60, 4 * (lease["spec"].get("leaseDurationSeconds") or 15))
        if age > limit:
            yield Finding(
                "CP-LEASE", "Lease", "kube-system", name, f"{name} last renewed its lease {duration(age)} ago.",
                evidence=[f"holder: {lease['spec'].get('holderIdentity') or 'nobody'}",
                          f"renewTime: {lease['spec'].get('renewTime')}", COMPONENT_ROLE[name]],
                depends=[pod_key(p) for p in c.list("pods") if labels(p).get("component") == name])


@check("CP-APISERVICE", needs=["apiservices"])
def api_services(c):
    for api in c.list("apiservices"):
        available = condition(api, "Available")
        service = api["spec"].get("service")
        if available.get("status") != "False" or not service:
            continue
        yield Finding(
            "CP-APISERVICE", "APIService", None, api["metadata"]["name"],
            f"The API {api['spec'].get('group')} is not available ({available.get('reason')}).",
            evidence=[f"message: {available.get('message')}",
                      f"backend Service: {service.get('namespace')}/{service.get('name')}"],
            depends=[key("Service", service.get("namespace"), service.get("name"))])


@check("CP-WEBHOOK", needs=["validatingwebhookconfigurations", "mutatingwebhookconfigurations",
                            "services", "endpointslices"])
def webhooks(c):
    for resource, kind in (("validatingwebhookconfigurations", "ValidatingWebhookConfiguration"),
                           ("mutatingwebhookconfigurations", "MutatingWebhookConfiguration")):
        for conf in c.list(resource):
            for hook in conf.get("webhooks") or []:
                service = (hook.get("clientConfig") or {}).get("service")
                if not service or hook.get("failurePolicy", "Fail") != "Fail":
                    continue
                ns, name = service["namespace"], service["name"]
                if not c.in_scope(ns):
                    continue
                if not c.get("services", ns, name):
                    problem = f"the Service {ns}/{name} does not exist"
                    fix = [f"The Service is gone, so the tool was probably uninstalled. "
                           f"Delete the leftover: `kubectl delete {kind.lower()} {conf['metadata']['name']}`."]
                elif not ready_endpoints(c, ns, name):
                    problem = f"the Service {ns}/{name} has no ready Pods"
                    fix = [f"Check the Pods of the webhook with `kubectl -n {ns} get pods`."]
                else:
                    continue
                covers = sorted({r for rule in hook.get("rules") or [] for r in rule.get("resources") or []})
                blocks_pods = any(r in ("*", "*/*", "pods") for r in covers)
                yield Finding(
                    "CP-WEBHOOK", kind, None, conf["metadata"]["name"],
                    f"The webhook {hook['name']} rejects requests, because {problem}.",
                    evidence=[f"failurePolicy: Fail, resources: {', '.join(covers) or 'none'}",
                              "It covers Pods, so no new Pod can start in the matching namespaces." if blocks_pods else ""],
                    fix=fix, severity=Severity.CRITICAL if blocks_pods else None,
                    depends=[key("Service", ns, name)], group=hook["name"])


def ready_endpoints(c, namespace, service) -> int:
    return sum(
        1 for piece in c.list("endpointslices")
        if piece["metadata"].get("namespace") == namespace
        and labels(piece).get("kubernetes.io/service-name") == service
        for endpoint in piece.get("endpoints") or []
        if (endpoint.get("conditions") or {}).get("ready", True))


@check("CP-CERT-EXPIRY")
def certificate(c):
    expiry = parse_time(c.meta.get("certificateExpiry"))
    if not expiry:
        return
    days = (expiry - c.now).days
    if days < 30:
        yield Finding("CP-CERT-EXPIRY", "APIServer", None, "certificate",
                      f"The certificate of the API server is valid for {days} more days." if days >= 0
                      else "The certificate of the API server has expired.",
                      evidence=[f"valid until {expiry:%Y-%m-%d %H:%M} UTC"],
                      severity=Severity.CRITICAL if days < 7 else None)


@check("CP-CSR-PENDING", needs=["certificatesigningrequests"])
def signing_requests(c):
    for csr in c.list("certificatesigningrequests"):
        meta = csr["metadata"]
        decided = (csr.get("status") or {}).get("conditions")
        if decided or c.age(meta.get("creationTimestamp")) < 120:
            continue
        spec = csr["spec"]
        yield Finding("CP-CSR-PENDING", "CertificateSigningRequest", None, meta["name"],
                      f"The request of {spec.get('username')} has waited for {duration(c.age(meta['creationTimestamp']))}.",
                      evidence=[f"signer: {spec.get('signerName')}", f"usages: {', '.join(spec.get('usages') or [])}"],
                      group=f"{spec.get('username')}|{spec.get('signerName')}")


def minor(version: str):
    match = re.match(r"v?(\d+)\.(\d+)", version or "")
    return (int(match.group(1)), int(match.group(2))) if match else None


@check("NODE-VERSION-SKEW", needs=["nodes"])
def version_skew(c):
    server = minor(c.meta.get("version"))
    for node in c.list("nodes"):
        text = node["status"].get("nodeInfo", {}).get("kubeletVersion", "")
        kubelet = minor(text)
        if not server or not kubelet:
            continue
        difference = server[1] - kubelet[1]
        if 0 <= difference <= 3:
            continue
        yield Finding("NODE-VERSION-SKEW", "Node", None, node["metadata"]["name"],
                      f"The kubelet is {'newer than the API server' if difference < 0 else f'{difference} minor versions behind'}.",
                      evidence=[f"kubelet: {text}", f"kube-apiserver: {c.meta.get('version')}"])
