from __future__ import annotations

from ..models import Finding, Severity, key
from ..paths import silent_problems
from ..util import condition, duration, is_finished, is_ready, labels, matches, pod_key, short, similar, workload_of
from . import check
from .nodes import broken_nodes, node_key


def in_namespace(c, resource, ns) -> list:
    return [o for o in c.list(resource) if o["metadata"].get("namespace") == ns]


@check("NET-NO-MATCH", "NET-NO-READY", "NET-TARGET-PORT", "NET-LB-PENDING", needs=["services", "pods"])
def services(c):
    for service in c.list("services"):
        meta, spec = service["metadata"], service["spec"]
        ns, name = meta.get("namespace"), meta["name"]
        if spec.get("type") == "LoadBalancer" and not (service.get("status") or {}).get("loadBalancer", {}).get("ingress") \
                and c.age(meta.get("creationTimestamp")) > 120:
            yield Finding("NET-LB-PENDING", "Service", ns, name,
                          f"The external address has been pending for {duration(c.age(meta['creationTimestamp']))}.",
                          evidence=[f"loadBalancerClass: {spec.get('loadBalancerClass') or 'not set'}"],
                          depends=[key("IPAddressPool", o["metadata"].get("namespace"), o["metadata"]["name"]) for o in c.list("customresources") if o["kind"] == "IPAddressPool"])
        selector = spec.get("selector")
        if not selector or spec.get("type") == "ExternalName":
            continue
        live = [p for p in in_namespace(c, "pods", ns) if not is_finished(p)]
        own = [p for p in live if matches({"matchLabels": selector}, labels(p))]
        if not own:
            yield no_match(c, ns, name, selector, live)
            continue
        if not any(is_ready(p) for p in own) and not spec.get("publishNotReadyAddresses"):
            if all(c.age(p["metadata"].get("creationTimestamp")) < 60 for p in own):
                continue
            yield Finding("NET-NO-READY", "Service", ns, name, f"None of the {len(own)} Pods behind this Service is Ready.",
                          evidence=[f"Pods: {short(p['metadata']['name'] for p in own)}"],
                          depends=[pod_key(p) for p in own] + [key(*workload(c, p)) for p in own] + [k for p in own for k in node_key(p["spec"].get("nodeName"))])
        yield from target_ports(ns, name, spec, own)


def workload(c, pod) -> tuple:
    kind, name = workload_of(c, pod)
    return kind, pod["metadata"].get("namespace"), name


def no_match(c, ns, name, selector, pods):
    text = ",".join(f"{k}={v}" for k, v in selector.items())
    evidence, fix = [f"selector: {text}"], []
    for resource, kind in (("deployments", "Deployment"), ("statefulsets", "StatefulSet")):
        for obj in in_namespace(c, resource, ns):
            template = obj["spec"]["template"]["metadata"].get("labels") or {}
            if matches({"matchLabels": selector}, template):
                if obj["spec"].get("replicas") == 0:
                    evidence.append(f"{kind} {obj['metadata']['name']} fits, but it is scaled to 0")
                    fix.append(f"If the application should run: `kubectl -n {ns} scale {kind.lower()} {obj['metadata']['name']} --replicas=1`.")
                    return Finding("NET-NO-MATCH", "Service", ns, name, "The workload behind this Service is scaled to 0.",
                                   evidence=evidence, fix=fix, severity=Severity.LOW)
                evidence.append(f"{kind} {obj['metadata']['name']} fits, but it has no Pods")
                return Finding("NET-NO-MATCH", "Service", ns, name, "The workload behind this Service has no Pods.", evidence=evidence,
                               fix=[f"Find out why {kind} {obj['metadata']['name']} has no Pods."],
                               depends=[key(kind, ns, obj["metadata"]["name"])])
    for label, value in selector.items():
        used = {labels(p)[label] for p in pods if label in labels(p)}
        if value in used:
            continue
        guess = similar(value, used)
        if guess:
            evidence.append(f"Pods in this namespace have {label}={guess}")
            patch = '{"spec":{"selector":{"%s":"%s"}}}' % (label, guess)
            fix.append(f"Probably a typing error. If {label}={guess} is right: `kubectl -n {ns} patch service {name} -p '{patch}'`.")
        elif used:
            evidence.append(f"values of the label {label} in this namespace: {short(sorted(used))}")
        else:
            evidence.append(f"no Pod in this namespace has the label {label}")
    fix.append("Make the selector of the Service equal to the labels in the Pod template of the workload." if not fix else "")
    return Finding("NET-NO-MATCH", "Service", ns, name, "No Pod has the labels of the selector.", evidence=evidence,
                   fix=[f for f in fix if f])


def target_ports(ns, name, spec, pods):
    for port in spec.get("ports") or []:
        target = port.get("targetPort", port["port"])
        declared = [p for pod in pods for x in pod["spec"]["containers"] + [
            i for i in pod["spec"].get("initContainers") or [] if i.get("restartPolicy") == "Always"] for p in x.get("ports") or []]
        names = {p.get("name") for p in declared if p.get("name")}
        numbers = {p["containerPort"] for p in declared}
        if isinstance(target, str) and not target.isdigit():
            if target in names:
                continue
            fix = f"Use a port that exists. Named ports of the Pods: {short(sorted(names)) or 'none'}. Numbers: {short(sorted(numbers)) or 'none'}."
            if len(numbers) == 1:
                patch = '{"spec":{"ports":[{"port":%d,"protocol":"%s","targetPort":%d}]}}' % (
                    port["port"], port.get("protocol", "TCP"), next(iter(numbers)))
                fix += f" For example: `kubectl -n {ns} patch service {name} -p '{patch}'`."
            yield Finding("NET-TARGET-PORT", "Service", ns, name, f"targetPort \"{target}\" does not exist in the Pods.",
                          evidence=[f"Service port {port['port']} -> targetPort {target}"], fix=[fix], group=str(port["port"]))
        elif numbers and int(target) not in numbers:
            # containerPort is only documentation, so this may still work
            yield Finding("NET-TARGET-PORT", "Service", ns, name, f"targetPort {target} is not one of the declared ports.",
                          evidence=[f"Service port {port['port']} -> targetPort {target}", f"ports declared by the Pods: {short(sorted(numbers))}",
                                    "containerPort is only information, so the Service works if the application really listens there."],
                          fix=[f"Check which port the application uses. If it is {short(sorted(numbers))}, correct targetPort."],
                          severity=Severity.LOW, group=str(port["port"]))


# ------------------------------------------------------------------ cluster network
@check("NET-DNS", needs=["pods", "nodes"])
def dns(c):
    if not c.list("nodes") or any(n["metadata"]["name"] == "openshift-dns" for n in c.list("namespaces")):
        return
    pods = [p for p in c.list("pods") if not is_finished(p)
            and (labels(p).get("k8s-app") in ("kube-dns", "coredns") or labels(p).get("app.kubernetes.io/name") == "coredns")]
    ready = [p for p in pods if is_ready(p)]
    if not pods:
        yield Finding("NET-DNS", "Service", "kube-system", "kube-dns", "No CoreDNS Pod was found.", severity=Severity.HIGH,
                      evidence=["No Pod has the label k8s-app=kube-dns.", "If your cluster uses another DNS server, you can ignore this."],
                      fix=["kubeadm: install CoreDNS again with `sudo kubeadm init phase addon coredns --kubeconfig /etc/kubernetes/admin.conf`."])
    elif len(ready) < len(pods) and any(c.age(p["metadata"].get("creationTimestamp")) > 60 for p in pods if p not in ready):
        yield Finding("NET-DNS", *workload(c, pods[0]), f"{len(ready)} of {len(pods)} CoreDNS Pods are Ready.",
                      evidence=[f"not ready: {short(p['metadata']['name'] for p in pods if p not in ready)}"],
                      severity=Severity.MEDIUM if ready else None,
                      depends=[pod_key(p) for p in pods if p not in ready] + [key(*workload(c, pods[0]))],
                      variables={"pod": pods[0]["metadata"]["name"]})


PROXY_REPLACEMENTS = ("cilium", "antrea-agent", "kube-router", "ovnkube-node", "calico-node")
PROXY_BUILT_IN = ("+k3s", "+rke2", "-gke", "+k0s", "-eks")


@check("NET-PROXY", needs=["pods", "nodes"])
def kube_proxy(c):
    versions = " ".join(n["status"].get("nodeInfo", {}).get("kubeletVersion", "") for n in c.list("nodes"))
    if not c.list("nodes") or any(x in versions for x in PROXY_BUILT_IN) or "microk8s" in versions:
        return
    names = [p["metadata"]["name"] for p in c.list("pods")]
    if not any(n.startswith(("kube-proxy", *PROXY_REPLACEMENTS)) for n in names):
        yield Finding("NET-PROXY", "DaemonSet", "kube-system", "kube-proxy", "No kube-proxy and no known replacement was found.",
                      evidence=[f"also not found: {', '.join(PROXY_REPLACEMENTS)}"])


CNI_AGENTS = ("cilium", "calico-node", "kube-flannel", "kindnet", "weave-net", "antrea-agent", "canal", "rke2-canal", "aws-node", "azure-cni",
              "kube-router", "ovnkube-node")


@check("NET-CNI", needs=["pods", "nodes"])
def cni(c):
    agents = {}
    for pod in c.list("pods"):
        kind, name = workload_of(c, pod)
        if kind == "DaemonSet" and name.startswith(CNI_AGENTS) and "envoy" not in name:
            agents.setdefault((pod["metadata"].get("namespace"), name), []).append(pod)
    complaining = [n for n in c.list("nodes") if condition(n, "Ready").get("status") == "False"
                   and any(x in condition(n, "Ready").get("message", "").lower() for x in ("cni", "network plugin", "networkpluginnotready"))]
    if not agents and complaining:
        yield Finding("NET-CNI", "Cluster", None, "network", "No network plugin is installed.",
                      evidence=[f"nodes that wait for a CNI: {short(n['metadata']['name'] for n in complaining)}",
                                f"no DaemonSet found with a name like {', '.join(CNI_AGENTS[:4])}"],
                      affected=[key("Node", None, n["metadata"]["name"]) for n in complaining])
    for (ns, name), pods in agents.items():
        bad = [p for p in pods if not is_ready(p) and c.age(p["metadata"].get("creationTimestamp")) > 60
               and p["spec"].get("nodeName") not in broken_nodes(c) - {n["metadata"]["name"] for n in complaining}]
        if bad:
            yield Finding("NET-CNI", "DaemonSet", ns, name, f"The network agent is not ready on {len(bad)} of {len(pods)} nodes.",
                          evidence=[f"nodes: {short(p['spec'].get('nodeName') for p in bad)}"],
                          affected=[key("Node", None, p["spec"].get("nodeName")) for p in bad if p["spec"].get("nodeName")],
                          depends=[pod_key(p) for p in bad] + [key("DaemonSet", ns, name)])


# ------------------------------------------------------------------ ingress and gateway
@check("NET-INGRESS-BACKEND", "NET-INGRESS-CLASS", needs=["ingresses", "services", "ingressclasses"])
def ingresses(c):
    classes = {k["metadata"]["name"]: k for k in c.list("ingressclasses")}
    default = [n for n, k in classes.items()
               if (k["metadata"].get("annotations") or {}).get("ingressclass.kubernetes.io/is-default-class") == "true"]
    for ingress in c.list("ingresses"):
        meta, spec = ingress["metadata"], ingress["spec"]
        ns, name = meta.get("namespace"), meta["name"]
        wanted = spec.get("ingressClassName")
        legacy = (meta.get("annotations") or {}).get("kubernetes.io/ingress.class")
        if (wanted and wanted not in classes) or (not wanted and not legacy and not default):
            yield Finding("NET-INGRESS-CLASS", "Ingress", ns, name,
                          f"The IngressClass {wanted} does not exist." if wanted else "The Ingress names no class, and there is no default class.",
                          evidence=[f"classes in the cluster: {short(sorted(classes)) or 'none'}"])
        routes = [("default backend", spec["defaultBackend"])] if spec.get("defaultBackend") else []
        for rule in spec.get("rules") or []:
            for path in (rule.get("http") or {}).get("paths") or []:
                routes.append((f"{rule.get('host', '*')}{path.get('path', '/')}", path["backend"]))
        for route, backend in routes:
            target = backend.get("service")
            if not target:
                continue
            service, port = c.get("services", ns, target["name"]), target.get("port") or {}
            if not service:
                others = [s["metadata"]["name"] for s in in_namespace(c, "services", ns)]
                guess = similar(target["name"], others)
                yield Finding("NET-INGRESS-BACKEND", "Ingress", ns, name, f"The Service {target['name']} does not exist.",
                              evidence=[f"route: {route} -> {target['name']}", f"Services in {ns}: {short(others) or 'none'}"],
                              fix=[f"Did you mean {guess}? Correct the name: `kubectl -n {ns} edit ingress {name}`." if guess else
                                   f"Create the Service {target['name']} in the namespace {ns}, or correct the name: `kubectl -n {ns} edit ingress {name}`."],
                              group=target["name"], depends=[key("Service", ns, target["name"])])
            elif service["spec"].get("ports") and not any(
                    p.get("name") == port.get("name") if port.get("name") else p["port"] == port.get("number") for p in service["spec"]["ports"]):
                have = [f"{p['port']}{' (' + p['name'] + ')' if p.get('name') else ''}" for p in service["spec"]["ports"]]
                yield Finding("NET-INGRESS-BACKEND", "Ingress", ns, name, f"The Service {target['name']} has no port {port.get('name') or port.get('number')}.",
                              evidence=[f"route: {route}", f"ports of the Service: {short(have)}"],
                              fix=[f"Use the port of the Service, not the port of the container: `kubectl -n {ns} edit ingress {name}`."],
                              group=target["name"] + "port")
        if c.has("secrets"):
            for tls in spec.get("tls") or []:
                secret = tls.get("secretName")
                if secret and not c.get("secrets", ns, secret):
                    yield Finding("CFG-MISSING-REF", "Ingress", ns, name, f"The TLS Secret {secret} does not exist.",
                                  evidence=[f"hosts: {short(tls.get('hosts') or ['*'])}"], group=secret,
                                  fix=[f"Create it: `kubectl -n {ns} create secret tls {secret} --cert=<file> --key=<file>`. "
                                       "If cert-manager should create it, look at `kubectl -n " + str(ns) + " get certificate`."])


@check("NET-GATEWAY")
def gateways(c):
    for resource, kind in (("gatewayclasses", "GatewayClass"), ("gateways", "Gateway"), ("httproutes", "HTTPRoute")):
        for obj in c.list(resource):
            meta, status = obj["metadata"], obj.get("status") or {}
            if c.age(meta.get("creationTimestamp")) < 60:
                continue
            groups = [("", status.get("conditions") or [])]
            groups += [(f"listener {x.get('name')}: ", x.get("conditions") or []) for x in status.get("listeners") or []]
            groups += [(f"parent {(x.get('parentRef') or {}).get('name')}: ", x.get("conditions") or []) for x in status.get("parents") or []]
            bad = [f"{where}{x['type']} is {x['status']} ({x.get('reason')}): {x.get('message', '')}" for where, group in groups for x in group
                   if x["type"] in ("Accepted", "Programmed", "ResolvedRefs") and x["status"] != "True"]
            silent = kind == "HTTPRoute" and not status.get("parents")
            if bad or silent:
                yield Finding("NET-GATEWAY", kind, meta.get("namespace"), meta["name"],
                              "No controller has answered for this route." if silent and not bad else f"The {kind} is not accepted or not complete.",
                              evidence=bad or ["status.parents is empty"],
                              fix=["Check that parentRefs names an existing Gateway, and that the Gateway API controller runs."] if silent else [])


@check("NET-ROUTE-BACKEND", needs=["services", "customresources"])
def route_backends(c):
    """Traefik and Istio accept a route with a wrong Service and write no status about it."""
    for obj, rule, backend, problem in silent_problems(c):
        ns, kind = obj["metadata"].get("namespace"), obj["kind"]
        full = f"{backend['ns']}/{backend['name']}"
        service = c.get("services", backend["ns"], backend["name"])
        guess = similar(backend["name"], [s["metadata"]["name"] for s in in_namespace(c, "services", backend["ns"])])
        if problem == "missing":
            text, fix = f"The Service {full} does not exist.", f"{f'Did you mean {guess}? ' if guess else ''}Create the Service, or correct its name: `kubectl -n {ns} edit {obj['_crd']} {obj['metadata']['name']}`."
        else:
            have = short(f"{p['port']}{' (' + p['name'] + ')' if p.get('name') else ''}" for p in service["spec"]["ports"])
            text, fix = f"The Service {full} has no port {backend['port']}.", f"Use a port of the Service ({have}): `kubectl -n {ns} edit {obj['_crd']} {obj['metadata']['name']}`."
        yield Finding("NET-ROUTE-BACKEND", kind, ns, obj["metadata"]["name"], text, evidence=[f"rule: {rule['match']} -> {full}:{backend.get('port')}", f"CRD: {obj['_crd']}"], fix=[fix],
                      group=f"{full}:{backend.get('port')}", variables={"kind": obj["_crd"]}, depends=[key("Service", backend["ns"], backend["name"])])


# ------------------------------------------------------------------ policies
@check("NET-POLICY-DNS", needs=["networkpolicies", "pods"])
def policy_dns(c):
    policies = {}
    for policy in c.list("networkpolicies"):
        types = policy["spec"].get("policyTypes") or (["Egress"] if "egress" in policy["spec"] else [])
        if "Egress" in types:
            policies.setdefault(policy["metadata"].get("namespace"), []).append(policy)
    hits = {}
    for pod in c.list("pods"):
        ns = pod["metadata"].get("namespace")
        if is_finished(pod) or pod["spec"].get("hostNetwork"):
            continue
        active = [p for p in policies.get(ns, []) if matches(p["spec"].get("podSelector") or {}, labels(pod))]
        if active and not any(allows_dns(rule) for p in active for rule in p["spec"].get("egress") or []):
            hits.setdefault((ns, active[0]["metadata"]["name"]), []).append(pod)
    for (ns, name), pods in hits.items():
        yield Finding("NET-POLICY-DNS", "NetworkPolicy", ns, name, f"{len(pods)} Pods may not send traffic to port 53.",
                      evidence=[f"Pods: {short(p['metadata']['name'] for p in pods)}",
                                "This is only a problem if the Pods use names. The policy may be intended."],
                      fix=["Allow DNS for the namespace. Save this as allow-dns.yaml and run `kubectl apply -f allow-dns.yaml`: "
                           "{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: allow-dns, namespace: " + str(ns) + "}, "
                           "spec: {podSelector: {}, policyTypes: [Egress], egress: [{to: [{namespaceSelector: {matchLabels: "
                           "{kubernetes.io/metadata.name: kube-system}}}], ports: [{protocol: UDP, port: 53}, {protocol: TCP, port: 53}]}]}}"],
                      variables={"pod": pods[0]["metadata"]["name"]})


def allows_dns(rule) -> bool:
    ports = rule.get("ports")
    if not ports:
        return True
    for port in ports:
        number = port.get("port")
        if number is None or number in (53, "dns", "dns-tcp"):
            return True
        if isinstance(number, int) and number <= 53 <= port.get("endPort", number):
            return True
    return False
