"""The way of the traffic: address -> entry -> route -> Service -> endpoint, with every port, and the place where it stops."""

from __future__ import annotations

from .routing import SILENT, gateway_api_route
from .util import is_ready, labels, matches, similar

COLUMNS = ["Clients", "Entry", "Route", "Service", "Endpoint"]
FOCUS = {"services", "ingresses", "gateways", "httproutes"}
MOST = 24  # endpoints of one Service that are drawn one by one
SECURE = {"HTTPS", "TLS"}


def text(value) -> str:
    return "" if value is None else str(value)


class Paths:
    def __init__(self, view):
        self.v, self.c = view, view.c
        self.nodes, self.edges = {}, {}
        self.outer = {}  # entry -> port that clients use
        self.by_ref = {}
        self.slices, self.lb, self.pods = {}, {}, {}
        for pod in self.c.list("pods"):
            self.pods.setdefault(pod["metadata"].get("namespace"), []).append(pod)
        for piece in self.c.list("endpointslices"):
            name = labels(piece).get("kubernetes.io/service-name")
            if name:
                self.slices.setdefault((piece["metadata"].get("namespace"), name), []).append(piece)
        for service in self.c.list("services"):
            for item in ((service.get("status") or {}).get("loadBalancer") or {}).get("ingress") or []:
                self.lb[item.get("ip") or item.get("hostname")] = service
        self.policies = {}
        for policy in self.c.list("networkpolicies"):
            if "Ingress" in ((policy.get("spec") or {}).get("policyTypes") or ["Ingress"]):
                self.policies.setdefault(policy["metadata"].get("namespace"), []).append(policy)
        for service in self.c.list("services"):
            self._service(service)
        self._gateways()
        self._ingresses()
        self._routes()
        self.position = {ident: index for index, ident in enumerate(self.nodes)}
        self.after, self.before = {}, {}
        for a, b in self.edges:
            self.after.setdefault(a, []).append(b)
            self.before.setdefault(b, []).append(a)

    # -- drawing --------------------------------------------------------------
    def node(self, ident, column, kind, title, facts=(), ref=None, state="ok", note=""):
        if ident not in self.nodes:
            self.nodes[ident] = {"id": ident, "column": column, "kind": kind, "title": title, "facts": [[a, text(b)] for a, b in facts if b not in (None, "", [])],
                                 "ref": ref if ref in self.v.refs else None, "state": state, "note": note}
            if ref:
                self.by_ref.setdefault(ref, []).append(ident)
        return ident

    def edge(self, a, b, label="", state="ok", note=""):
        old = self.edges.get((a, b))
        if old:
            if label and label not in old["label"].split(", "):
                old["label"] = f"{old['label']}, {label}" if old["label"] else label
            if state == "bad":
                old.update(state=state, note=old["note"] or note)
        else:
            self.edges[(a, b)] = {"from": a, "to": b, "label": label, "state": state, "note": note}

    # -- Service and endpoints --------------------------------------------------
    @staticmethod
    def service_id(ns, name):
        return f"svc:{ns}/{name}"

    def _service(self, service):
        meta, spec = service["metadata"], service.get("spec") or {}
        ns, name = meta.get("namespace"), meta["name"]
        me, ref = self.service_id(ns, name), f"services/{ns}/{name}"
        ports = spec.get("ports") or []
        shown = [f"{p['port']} → {p.get('targetPort', p['port'])} {p.get('protocol', 'TCP')}" + (f" ({p['name']})" if p.get("name") else "") for p in ports]
        headless = spec.get("clusterIP") == "None"
        self.node(me, 3, "Service", name, [("Namespace", ns), ("Type", spec.get("type")), ("Address", "none, clients get the Pod addresses" if headless else spec.get("clusterIP")),
                                           ("Ports", "; ".join(shown))], ref)
        if spec.get("type") == "ExternalName":
            other = self.node(f"dns:{spec.get('externalName')}", 4, "Outside name", spec.get("externalName"), [("Answer", "DNS CNAME, no ports are checked")])
            self.edge(me, other, "DNS")
            return
        self._outside(service, me, ports)
        found, wrong = {}, []
        for port in ports:
            served = False
            for piece in self.slices.get((ns, name), []):
                match = next((p for p in piece.get("ports") or [] if (p.get("name") or "") == (port.get("name") or "")), None)
                if not match:
                    continue
                for endpoint in piece.get("endpoints") or []:
                    served = True
                    for address in (endpoint.get("addresses") or [])[:1]:
                        found.setdefault(address, (endpoint, []))[1].append((port, match))
            if not served:
                wrong.append(port)
        pods = [p for p in self.pods.get(ns, []) if spec.get("selector") and matches({"matchLabels": spec["selector"]}, labels(p))]
        if not found and self.c.has("endpointslices"):
            note = "No Pod has the labels of the selector." if spec.get("selector") and not pods else \
                "The Pods have no port that fits targetPort." if pods and any(is_ready(p) for p in pods) else \
                "No Pod behind this Service has an address yet." if pods else "It has no selector and no endpoints."
            self.nodes[me].update(state="bad", note=note)
        elif wrong and found:
            self.nodes[me].update(state="warn", note="Port " + ", ".join(str(p["port"]) for p in wrong) + " has no endpoint. targetPort does not exist in the Pods.")
        order = sorted(found.items(), key=lambda x: ((x[1][0].get("conditions") or {}).get("ready", True), x[0]))
        for address, (endpoint, used) in order[:MOST]:
            self._endpoint(me, ns, address, endpoint, used)
        if len(order) > MOST:
            rest = order[MOST:]
            ready = sum((e.get("conditions") or {}).get("ready", True) for _, (e, _) in rest)
            other = self.node(f"more:{me}", 4, "Endpoints", f"{len(rest)} more endpoints", [("Ready", f"{ready} of {len(rest)}")], state="ok" if ready else "bad")
            self.edge(me, other, "", "ok" if ready else "bad")

    def _outside(self, service, me, ports):
        """Load balancer addresses and node ports lead directly to a Service."""
        spec = service["spec"]
        given = ((service.get("status") or {}).get("loadBalancer") or {}).get("ingress") or []
        for item in given:
            address = item.get("ip") or item.get("hostname")
            self.edge(self.node(f"ip:{address}", 0, "Load balancer", address), me, ", ".join(f"port {p['port']}" for p in ports))
        if spec.get("type") == "LoadBalancer" and not given:
            self.edge(self.node(f"wait:{me}", 0, "Load balancer", "no address yet", state="warn", note="No load balancer has given this Service an address."), me, "", "warn")
        doors = [p for p in ports if p.get("nodePort")]
        if doors and spec.get("type") == "NodePort":
            first = next((a["address"] for n in self.c.list("nodes") for a in (n.get("status") or {}).get("addresses") or [] if a["type"] == "InternalIP"), "node address")
            self.edge(self.node(f"nodeport:{me}", 0, "Node port", "every node", [("For example", f"{first}:{doors[0]['nodePort']}")]), me, ", ".join(f"port {p['nodePort']}" for p in doors))

    def _endpoint(self, me, ns, address, endpoint, used):
        target = endpoint.get("targetRef") or {}
        pod = self.c.get("pods", ns, target.get("name")) if target.get("kind") == "Pod" else None
        ref = f"pods/{ns}/{target['name']}" if pod else None
        ready = (endpoint.get("conditions") or {}).get("ready", True)
        state = "ok" if ready else "bad"
        note = "" if ready else f"The Pod is not Ready ({self.v.pod_word(pod)}), so it gets no traffic." if pod else "This address is not ready."
        me2 = self.node(f"ep:{ref or address}", 4, "Pod" if pod else "Address", target.get("name") or address,
                        [("Address", address), ("Node", endpoint.get("nodeName")), ("Zone", endpoint.get("zone"))], ref, state, note)
        for _, match in used:
            blocked, why = self._policy(pod, match.get("port"), match.get("protocol", "TCP"))
            if why and not self.nodes[me2]["note"]:
                self.nodes[me2]["note"] = why
            self.edge(me, me2, f"port {match.get('port')}", "bad" if blocked or not ready else "ok", why if blocked else note)
            if blocked:
                self.nodes[me2]["state"] = "bad"

    def _policy(self, pod, port, protocol) -> tuple:
        """(blocked, text). superX does not know who the client is, so a rule for the port counts as open."""
        if not pod or pod["spec"].get("hostNetwork"):
            return False, ""
        active = [p for p in self.policies.get(pod["metadata"].get("namespace"), []) if matches(p["spec"].get("podSelector") or {}, labels(pod))]
        if not active:
            return False, ""
        names = ", ".join(p["metadata"]["name"] for p in active)
        named = {p.get("name") for x in pod["spec"]["containers"] for p in x.get("ports") or [] if p.get("containerPort") == port}
        for policy in active:
            for rule in policy["spec"].get("ingress") or []:
                if not rule.get("ports") or any(
                        p.get("protocol", "TCP") == protocol and (p.get("port") is None or p["port"] == port or p["port"] in named - {None}
                                                                 or isinstance(p["port"], int) and p["port"] <= (port or 0) <= p.get("endPort", p["port"])) for p in rule["ports"]):
                    return False, f"NetworkPolicy {names} allows only some clients." if rule.get("from") else ""
        return True, f"NetworkPolicy {names} blocks incoming traffic on port {port}."

    # -- entries ----------------------------------------------------------------
    def _served_by(self, address):
        service = self.lb.get(address)
        return f"{service['metadata'].get('namespace')}/{service['metadata']['name']}" if service else None

    def _outer_port(self, address, port):
        """A listener can use the port of the container (Traefik: 8000), while the load balancer offers another one (80)."""
        service = self.lb.get(address)
        if not service or any(p["port"] == port for p in service["spec"].get("ports") or []):
            return port
        names = {p.get("name") or "" for piece in self.slices.get((service["metadata"].get("namespace"), service["metadata"]["name"]), []) for p in piece.get("ports") or [] if p.get("port") == port}
        return next((p["port"] for p in service["spec"]["ports"] if (p.get("name") or "") in names or p.get("targetPort") == port), port)

    def _gateways(self):
        for gateway in self.c.list("gateways"):
            meta, spec, status = gateway["metadata"], gateway.get("spec") or {}, gateway.get("status") or {}
            ns, name = meta.get("namespace"), meta["name"]
            ref = f"gateways/{ns}/{name}"
            addresses = [a.get("value") for a in status.get("addresses") or []]
            known = {x.get("name"): x for x in status.get("listeners") or []}
            for listener in spec.get("listeners") or []:
                bad = [x for x in [*(status.get("conditions") or []), *(known.get(listener["name"], {}).get("conditions") or [])]
                       if x.get("type") in ("Accepted", "Programmed", "ResolvedRefs") and x.get("status") == "False"]
                silent = not status.get("conditions") or all(x.get("reason") == "Pending" for x in status["conditions"])
                secrets = [r.get("name") for r in (listener.get("tls") or {}).get("certificateRefs") or []]
                me = self.node(f"gw:{ns}/{name}/{listener['name']}", 1, "Gateway listener", f"{name}, {listener['name']}",
                               [("Listens on", f"{listener.get('protocol')} port {listener.get('port')}"), ("Host", listener.get("hostname") or "every host"), ("Namespace", ns), ("Class", spec.get("gatewayClassName")),
                                ("Certificate", ", ".join(filter(None, secrets))), ("Served by", next(filter(None, map(self._served_by, addresses)), None))], ref,
                               "bad" if bad or silent else "ok", f"{bad[0]['type']}=False: {bad[0].get('message')}" if bad else "No controller has answered for this Gateway." if silent else "")
                doors = {self._outer_port(a, listener.get("port")) for a in addresses} or {listener.get("port")}
                self.outer[me] = next(iter(doors))
                self._addresses(me, addresses, ", ".join(f"port {d}" if d == listener.get("port") else f"port {d} → {listener.get('port')}" for d in sorted(doors, key=str)))
        for obj, data in self._custom("gateway"):
            ns, name = obj["metadata"].get("namespace"), obj["metadata"]["name"]
            for item in data["listeners"]:
                me = self.node(f"istio:{ns}/{name}/{item['name']}", 1, "Istio Gateway", f"{name}, {item['name']}",
                               [("Listens on", f"{item['protocol']} port {item['port']}"), ("Host", item["host"]), ("Certificate", item["tls"]), ("Namespace", ns)], self._ref(obj))
                self._addresses(me, [a for a, s in self.lb.items() if labels(s).get("istio") == "ingressgateway" or "istio" in s["metadata"]["name"]], f"port {item['port']}")

    def _addresses(self, entry, addresses, label):
        if not addresses:
            self.edge(self.node(f"wait:{entry}", 0, "Clients", "no address yet", state="warn", note="The controller has not published an address."), entry, label, "warn")
        for address in addresses:
            self.edge(self.node(f"ip:{address}", 0, "Address", address), entry, label)

    def _custom(self, role):
        for obj in self.c.list("customresources"):
            data = obj.get("_routing")
            if data and data.get("role") == role:
                yield obj, data

    @staticmethod
    def _ref(obj):
        return f"cr:{obj['_crd']}/{obj['metadata'].get('namespace') or ''}/{obj['metadata']['name']}"

    # -- routes -----------------------------------------------------------------
    def _to_backend(self, rule, ns, backend, extra=""):
        """Connect a rule with a Service, and explain why if this is not possible."""
        space, name, port = backend.get("ns") or ns, backend["name"], backend.get("port")
        weight = f"weight {backend['weight']}" if backend.get("weight") not in (None, 1, 100) else ""
        label = ", ".join(x for x in (f"port {port}" if port is not None else "", weight) if x)
        if backend["kind"] == "HTTPProxy":
            for other in [i for i in self.nodes if i.startswith(f"rule:cr:httpproxies.projectcontour.io/{space}/{name}#")]:
                self.edge(rule, other, "includes")
            return
        if backend["kind"] != "Service":
            other = self.node(f"other:{space}/{name}", 3, backend["kind"], name, [("Namespace", space)], state="warn", note="superX cannot follow this type of backend.")
            self.edge(rule, other, label, "warn")
            return
        service = self.c.get("services", space, name)
        me = self.service_id(space, name)
        if not service:
            guess = similar(name, [s["metadata"]["name"] for s in self.c.list("services") if s["metadata"].get("namespace") == space])
            self.node(me, 3, "Service", name, [("Namespace", space)], None, "bad", f"This Service does not exist.{f' Did you mean {guess}?' if guess else ''}")
            self.edge(rule, me, label, "bad", "The Service does not exist.")
            return
        ports = service["spec"].get("ports") or []
        fits = port is None or any(p["port"] == port or str(p["port"]) == str(port) or p.get("name") == port for p in ports)
        if not fits:
            why = f"The Service has no port {port}. It has {', '.join(str(p['port']) for p in ports)}."
            self.edge(rule, me, label, "bad", why)
        else:
            self.edge(rule, me, label, "warn" if extra else "ok", extra)

    def _ingresses(self):
        classes = {k["metadata"]["name"]: k for k in self.c.list("ingressclasses")}
        default = next((n for n, k in classes.items() if (k["metadata"].get("annotations") or {}).get("ingressclass.kubernetes.io/is-default-class") == "true"), None)
        for ingress in self.c.list("ingresses"):
            meta, spec = ingress["metadata"], ingress.get("spec") or {}
            ns, name = meta.get("namespace"), meta["name"]
            ref = f"ingresses/{ns}/{name}"
            legacy = (meta.get("annotations") or {}).get("kubernetes.io/ingress.class")
            wanted = spec.get("ingressClassName") or legacy or default
            addresses = [x.get("ip") or x.get("hostname") for x in ((ingress.get("status") or {}).get("loadBalancer") or {}).get("ingress") or []]
            controller = ((classes.get(wanted) or {}).get("spec") or {}).get("controller")
            broken = not controller and not legacy
            entry = self.node(f"class:{wanted or 'none'}:{','.join(filter(None, addresses))}", 1, "Ingress controller", wanted or "no class",
                              [("Controller", controller), ("Served by", next(filter(None, map(self._served_by, addresses)), None))], f"ingressclasses//{wanted}" if controller else None,
                              "bad" if broken else "ok", (f"The IngressClass {wanted} does not exist." if wanted else "The Ingress names no class and there is no default.") if broken else "")
            tls = {h: t.get("secretName") for t in spec.get("tls") or [] for h in t.get("hosts") or ["*"]}
            self._addresses(entry, addresses, "port 80" + (", port 443" if spec.get("tls") else ""))
            rules = [("*", {"path": "/ (default backend)", "backend": spec["defaultBackend"]})] if spec.get("defaultBackend") else []
            rules += [(r.get("host") or "*", p) for r in spec.get("rules") or [] for p in (r.get("http") or {}).get("paths") or []]
            for index, (host, path) in enumerate(rules):
                secret = tls.get(host) or tls.get("*")
                lost = secret and self.c.has("secrets") and not self.c.get("secrets", ns, secret)
                me = self.node(f"rule:{ref}#{index}", 2, "Ingress", f"{'every host' if host == '*' else host}{path.get('path') or '/'}",
                               [("Ingress", name), ("Namespace", ns), ("Match", path.get("pathType")), ("Certificate", secret)], ref, "warn" if lost else "ok",
                               f"The TLS Secret {secret} does not exist." if lost else "")
                self.edge(entry, me, "HTTPS" if secret else "HTTP")
                service = (path.get("backend") or {}).get("service")
                if service:
                    port = service.get("port") or {}
                    self._to_backend(me, ns, {"kind": "Service", "ns": ns, "name": service["name"], "port": port.get("name") or port.get("number")})
                elif (path.get("backend") or {}).get("resource"):
                    other = path["backend"]["resource"]
                    self._to_backend(me, ns, {"kind": other.get("kind"), "ns": ns, "name": other.get("name")})
            self._left_out(ref, rules)

    def _left_out(self, ref, rules):
        """Ingress controllers such as Traefik and Contour skip a rule with a wrong backend. The next rule that fits then gets the request."""
        def broken(index):
            return any(e["state"] == "bad" for (a, _), e in self.edges.items() if a == f"rule:{ref}#{index}")
        for index, (host, path) in enumerate(rules):
            if not broken(index):
                continue
            text_path = path.get("path") or "/"
            fits = [(len(p.get("path") or "/"), i) for i, (h, p) in enumerate(rules) if i != index and h in (host, "*") and p.get("pathType") != "Exact" and not broken(i)
                    and (text_path + "/").startswith((p.get("path") or "/").rstrip("/") + "/")]
            if fits:
                other = f"rule:{ref}#{max(fits)[1]}"
                node = self.nodes[f"rule:{ref}#{index}"]
                node.update(state="warn", fallback=other, note=f"Many controllers skip a rule with a wrong backend. Requests then go to the rule {self.nodes[other]['title']} and get the wrong application.")

    def _routes(self):
        routes = [(o, gateway_api_route("HTTPRoute", o.get("spec") or {}), "HTTPRoute", f"httproutes/{o['metadata'].get('namespace')}/{o['metadata']['name']}") for o in self.c.list("httproutes")]
        for o in self.c.list("openshiftroutes"):
            spec = o.get("spec") or {}
            targets = [t for t in [spec.get("to"), *(spec.get("alternateBackends") or [])] if t]
            routes.append((o, {"hosts": [spec.get("host") or "*"], "tls": None, "secure": bool(spec.get("tls")), "entries": [], "parents": [], "rules": [
                {"match": spec.get("path") or "/", "backends": [{"kind": t.get("kind") or "Service", "ns": None, "name": t.get("name"), "port": None, "weight": t.get("weight")} for t in targets]}]},
                "Route", f"openshiftroutes/{o['metadata'].get('namespace')}/{o['metadata']['name']}"))
        routes += [(o, d, o["kind"], self._ref(o)) for o, d in self._custom("route") if not o["_crd"].startswith("httproutes.")]
        pending = []
        for obj, data, kind, ref in routes:
            ns, name, status = obj["metadata"].get("namespace"), obj["metadata"]["name"], obj.get("status") or {}
            hosts = ", ".join(data["hosts"]) or ("" if data["entries"] or kind.startswith("IngressRoute") else "every host")
            parents, reported = data["parents"], status.get("parents") or []
            invalid = kind == "HTTPProxy" and status.get("currentStatus") in ("invalid", "orphaned")
            for index, rule in enumerate(data["rules"]):
                match = rule["match"]
                title = match if kind.startswith("IngressRoute") else f"{hosts}{match}" if match.startswith("/") else f"{hosts} {match}"
                lost = data.get("tls") and self.c.has("secrets") and "/" not in str(data["tls"]) and not self.c.get("secrets", ns, data["tls"])
                me = self.node(f"rule:{ref}#{index}", 2, kind, title, [("Name", name), ("Namespace", ns), ("Certificate", data.get("tls"))], ref,
                               "bad" if invalid else "warn" if lost else "ok", text(status.get("description")) if invalid else f"The TLS Secret {data['tls']} does not exist." if lost else "")
                for parent in parents:
                    self._to_parent(me, ns, data, parent, reported, kind)
                if not parents and not (kind == "HTTPProxy" and not data["hosts"]):
                    self._own_entry(me, kind, data)
                pending += [(me, ns, backend) for backend in rule["backends"]]
                if not rule["backends"] and rule.get("redirect"):
                    self.nodes[me]["facts"].append(["Answer", "redirect, no Service is needed"])
                elif not rule["backends"] and not invalid:
                    self.nodes[me].update(state="bad", note="This rule names no Service.")
        for me, ns, backend in pending:  # after all rules exist, because an HTTPProxy can include another one
            self._to_backend(me, ns, backend)

    def _own_entry(self, me, kind, data):
        """Traefik and Contour serve their routes without a Gateway object."""
        product = "Contour" if kind == "HTTPProxy" else "Traefik" if kind.startswith("IngressRoute") else "OpenShift router" if kind == "Route" else kind
        doors = [(a, s) for a, s in self.lb.items() if product.lower() in f"{s['metadata']['name']} {s['metadata'].get('namespace')} {labels(s).get('app.kubernetes.io/name', '')}".lower()
                 or product == "Contour" and "envoy" in s["metadata"]["name"]]
        ports = {p.get("name"): p["port"] for _, s in doors for p in s["spec"].get("ports") or []}
        for door in data["entries"] or ["default"]:
            entry = self.node(f"product:{product}:{door}", 1, product, product if door == "default" else f"{product}, entry point {door}",
                              [("Listens on", f"port {ports[door]}" if door in ports else None), ("Served by", self._served_by(doors[0][0]) if doors else None)])
            self._addresses(entry, [a for a, _ in doors], f"port {ports[door]}" if door in ports else "")
            self.edge(entry, me, "HTTPS" if data.get("secure") else "")

    def _to_parent(self, me, ns, data, parent, reported, kind):
        space, name = parent.get("ns") or ns, parent["name"]
        if name == "mesh" and kind == "VirtualService":
            self.edge(self.node("mesh", 1, "Istio mesh", "Pods inside the mesh"), me)
            return
        prefix = "istio" if kind == "VirtualService" else "gw"
        listeners = [i for i in self.nodes if i.startswith(f"{prefix}:{space}/{name}/")]
        if not listeners:
            missing = self.node(f"{prefix}:{space}/{name}/", 1, parent["kind"], name, [("Namespace", space)], state="bad", note=f"The {parent['kind']} {space}/{name} does not exist.")
            self.edge(missing, me, "", "bad", "The parent does not exist.")
            return
        answers = [r for r in reported if (r.get("parentRef") or {}).get("name") == name]
        gateway = self.c.get("gateways", space, name) if prefix == "gw" else None
        for ident in listeners:
            section = ident.rsplit("/", 1)[1]
            if parent.get("section") and section != parent["section"]:
                continue
            listener = next((x for x in ((gateway or {}).get("spec") or {}).get("listeners") or [] if x["name"] == section), {})
            if parent.get("port") and listener.get("port") != parent["port"]:
                continue
            if listener.get("hostname") and data["hosts"] and not any(same_host(listener["hostname"], h) for h in data["hosts"]):
                continue
            # Some controllers (Traefik) answer once for each listener, others once for the whole Gateway.
            answer = next((r for wanted in (section, parent.get("section")) for r in answers if r["parentRef"].get("sectionName") == wanted), None)
            bad = next((x for x in (answer or {}).get("conditions") or [] if x.get("type") == "Accepted" and x.get("status") != "True"), None)
            silent = prefix == "gw" and answer is None
            why = f"The Gateway refuses this route: {bad.get('message')}" if bad else "No controller has answered for this route." if silent else ""
            self.edge(ident, me, listener.get("protocol") or "", "bad" if bad or silent else "ok", why)
        if not any(b == me for _, b in self.edges):
            self.edge(listeners[0], me, "", "bad", "No listener of the Gateway fits the host name, port or section of this route.")

    # -- answer for one object --------------------------------------------------
    def focus(self, ref: str):
        """Everything before and after this object, and a verdict."""
        start = [i for i in self.by_ref.get(ref, []) if i in self.nodes]
        if not start:
            return None
        def walk(first, step):
            seen, todo = set(first), list(first)
            while todo:
                for other in step.get(todo.pop(), []):
                    if other not in seen:
                        seen.add(other)
                        todo.append(other)
            return seen
        down, up = walk(start, self.after), walk(start, self.before)
        chosen = sorted(down | up, key=self.position.get)  # always the same order
        nodes = {i: dict(self.nodes[i], sev=self.v.severity(self.nodes[i]["ref"]) if self.nodes[i]["ref"] else None, focus=i in start) for i in chosen}
        edges = [dict(self.edges[(a, b)]) for a in chosen for b in self.after.get(a, []) if a in up and b in up or a in down and b in down]
        if ref.startswith("services/"):
            self._inside(ref, nodes, edges)
        verdict = self._verdict(nodes, edges, start)
        return {"ref": ref, "title": ref.split("/", 2)[2], "kind": self.v.kind_of(ref), "columns": COLUMNS, "nodes": in_order(nodes, edges),
                "edges": edges, **verdict, "steps": self._steps(nodes, edges), "tests": self._tests(nodes, edges)}

    def _inside(self, ref, nodes, edges):
        """Pods can call a Service directly, without an entry."""
        _, ns, name = ref.split("/", 2)
        me = self.service_id(ns, name)
        service = self.v.refs[ref]
        ports = ", ".join(f"port {p['port']}" for p in service["spec"].get("ports") or [])
        nodes["inside"] = {"id": "inside", "column": 0, "kind": "Pods in the cluster", "title": f"{name}.{ns}", "facts": [["Full name", f"{name}.{ns}.svc.cluster.local"]], "ref": None, "state": "ok", "note": "",
                           "sev": None, "focus": False}
        edges.append({"from": "inside", "to": me, "label": ports, "state": "ok", "note": ""})

    @staticmethod
    def _verdict(nodes, edges, start) -> dict:
        good = {}
        for e in edges:
            if e["state"] != "bad" and nodes[e["from"]]["state"] != "bad" and nodes[e["to"]]["state"] != "bad":
                good.setdefault(e["from"], []).append(e["to"])
        targets = {e["to"] for e in edges}
        first = [i for i in nodes if i not in targets]
        seen, todo = set(first), list(first)
        while todo:
            for other in good.get(todo.pop(), []):
                if other not in seen:
                    seen.add(other)
                    todo.append(other)
        ends = [i for i, n in nodes.items() if n["column"] == 4]
        reached = [i for i in ends if i in seen and nodes[i]["state"] != "bad"]
        for e in edges:
            e["live"] = e["from"] in seen and e["to"] in good.get(e["from"], [])
        breaks = []
        for n in nodes.values():
            if n["state"] in ("bad", "warn") and n["note"]:
                breaks.append((n["state"] != "bad", n["column"], f"{n['kind']} {n['title']}: {n['note']}"))
        for e in edges:
            if e["state"] == "bad" and e["note"] and nodes[e["to"]]["note"] != e["note"] and nodes[e["to"]]["state"] != "bad":
                breaks.append((False, nodes[e["from"]]["column"] + .5, f"{nodes[e['from']]['title']} to {nodes[e['to']]['title']}: {e['note']}"))
        breaks = [t for _, _, t in sorted(dict.fromkeys(breaks))]
        redirect = any(["Answer", "redirect, no Service is needed"] in n["facts"] for n in nodes.values())
        if not ends:
            state, words = ("ok", "This route only redirects. It needs no Service.") if redirect and not breaks else ("bad", "Traffic does not reach any endpoint.")
        elif not reached:
            state, words = "bad", "Traffic does not reach any endpoint."
        else:
            state = "warn" if len(reached) < len(ends) or any(n["state"] == "bad" for n in nodes.values()) or any(e["state"] == "bad" for e in edges) else "ok"
            words = f"The way is open to {len(reached)} of {len(ends)} endpoints." if len(ends) > 1 else "The way to the endpoint is open."
        return {"state": state, "verdict": words, "breaks": breaks[:12]}

    @staticmethod
    def _steps(nodes, edges) -> list:
        """What happens to a request, in words, with the real names."""
        by = [[n for n in nodes.values() if n["column"] == i] for i in range(5)]
        out = []
        if by[0]:
            where = [n["title"] for n in by[0] if not n["title"].startswith("no address")]
            inside = len(by[0]) == 1 and by[0][0]["id"] == "inside"
            out.append(["Client", f"A Pod asks the cluster DNS for {where[0]} and gets the address of the Service. The Service has no way in from outside the cluster." if inside else
                        f"A client opens a connection to {', '.join(where[:3])}. DNS must point the host name to this address." if where else
                        "There is no address yet, so clients outside the cluster cannot connect."])
        if by[1]:
            out.append(["Entry", f"{by[1][0]['kind']} {by[1][0]['title']} accepts the connection. If there is a certificate, TLS ends here. It then reads the host name and the path."])
        if by[2]:
            out.append(["Route", f"The first rule that fits decides, for example {by[2][0]['title']}. It names a Service and a Service port. A host or path without a rule gets the answer 404."])
        if by[3]:
            port = next((f[1] for f in by[3][0]["facts"] if f[0] == "Ports"), "")
            out.append(["Service", f"The Service {by[3][0]['title']} translates its port to the port of the Pod ({port or 'no ports'}). It is only a rule on each node, made by kube-proxy or Cilium. "
                        "Many entry controllers skip it and send the request directly to the Pod address."])
        if by[4]:
            out.append(["Endpoint", "The EndpointSlices list the address and port of each Pod with the labels of the selector. Only Pods that are Ready get traffic."])
        return out

    def _tests(self, nodes, edges) -> list:
        """Commands that test the way step by step, from the inside to the outside."""
        out = []
        # Prefer the object that was selected, then a way that works, so that the commands show a good answer first.
        live = {e["to"] for e in edges if e["live"]}
        order = sorted(nodes.values(), key=lambda n: (not n["focus"], n["id"] not in live))
        service = next((n for n in order if n["kind"] == "Service" and n["ref"]), None)
        if service:
            _, ns, name = service["ref"].split("/", 2)
            ports = self.v.refs[service["ref"]]["spec"].get("ports") or [{"port": 80}]
            port = ports[0]["port"]
            out += ["# 1. Which addresses are behind the Service?", f"kubectl -n {ns} get endpointslices -l kubernetes.io/service-name={name} -o wide",
                    "# 2. Does the Service answer inside the cluster?",
                    f"kubectl -n {ns} run superx-test --rm -it --restart=Never --image=busybox:1.36 -- wget -qO- -T 5 http://{name}.{ns}:{port}",
                    "# 3. Does it answer without the entry? Open http://localhost:8080 while this runs.", f"kubectl -n {ns} port-forward service/{name} 8080:{port}"]
        rule = next((n for n in order if n["column"] == 2 and n["kind"] in ("Ingress", "HTTPRoute", "HTTPProxy")), None)
        entry = next((e for e in edges if rule and e["to"] == rule["id"]), {"label": "", "from": None})
        address = next((nodes[e["from"]]["title"] for e in edges if e["to"] == entry["from"] and e["from"].startswith("ip:")), None)
        if rule and address:
            host, slash, path = rule["title"].split(" ")[0].partition("/")
            host = "" if rule["title"].startswith("every host") else host.split(",")[0].replace("*", "test")
            secure = entry["label"] in SECURE
            listen = next((f[1] for f in nodes[entry["from"]]["facts"] if f[0] == "Listens on"), "")
            port = self.outer.get(entry["from"]) or (listen.rsplit(" ", 1)[-1] if listen else "443" if secure else "80")
            scheme = "https" if secure else "http"
            out.append("# 4. Does the entry answer? This works without DNS.")
            out.append(f"curl -v{'k' if secure else ''} --resolve {host}:{port}:{address} {scheme}://{host}:{port}/{path}" if host else f"curl -v{'k' if secure else ''} {scheme}://{address}:{port}/")
        return out

    def overview(self) -> list:
        """One row for each way into the cluster, for the menu."""
        rows = []
        wanted = [r for r in self.by_ref if r.split("/", 1)[0] in ("gateways", "ingresses", "httproutes", "openshiftroutes") or r.startswith("cr:")]
        wanted += [f"services/{s['metadata'].get('namespace')}/{s['metadata']['name']}" for s in self.c.list("services")]
        for ref in dict.fromkeys(wanted):
            if not ref.startswith("services/") and self.by_ref[ref][0].startswith("ep:"):
                continue
            found = self.focus(ref)
            if not found:
                continue
            own = [n for n in found["nodes"] if n["focus"]]
            ports = [f[1] for n in own for f in n["facts"] if f[0] in ("Ports", "Listens on")]
            rows.append({"ref": ref, "kind": found["kind"], "ns": ref.split("/", 2)[1], "name": found["title"], "state": found["state"], "verdict": found["verdict"],
                         "first": found["breaks"][0] if found["breaks"] else "", "outside": any(n["column"] == 0 and n["id"] != "inside" for n in found["nodes"]) or not ref.startswith("services/"),
                         "address": ", ".join(n["title"] for n in found["nodes"] if n["column"] == 0 and n["id"] != "inside")[:120],
                         "what": "; ".join(dict.fromkeys(ports or [n["title"] for n in own]))[:160]})
        order = {"bad": 0, "warn": 1, "ok": 2}
        return sorted(rows, key=lambda r: (order[r["state"]], not r["outside"], r["ns"], r["name"]))


def in_order(nodes, edges) -> list:
    """Cards next to the cards that they belong to, so that the lines cross less."""
    place, out = {}, []
    for column in range(len(COLUMNS)):
        def middle(n):
            before = [place[e["from"]] for e in edges if e["to"] == n["id"] and e["from"] in place]
            return sum(before) / len(before) if before else 0.5
        cards = sorted((n for n in nodes.values() if n["column"] == column), key=lambda n: (round(middle(n), 3), n["title"]))
        for index, card in enumerate(cards):
            place[card["id"]] = (index + 0.5) / len(cards)
        out += cards
    return out


def same_host(a: str, b: str) -> bool:
    """Do two host names meet? *.example.com fits shop.example.com."""
    if a == b:
        return True
    for wild, other in ((a, b), (b, a)):
        if wild.startswith("*.") and other.endswith(wild[1:]):
            return True
    return False


def silent_problems(c) -> list:
    """Wrong backends in types that do not report them. [(object, route rule, backend, problem)]"""
    out = []
    for obj in c.list("customresources"):
        data = obj.get("_routing")
        if not data or data.get("role") != "route" or obj["kind"] not in SILENT:
            continue
        ns = obj["metadata"].get("namespace")
        for rule in data["rules"]:
            for backend in rule["backends"]:
                space = backend.get("ns") or ns
                if backend["kind"] != "Service" or not c.in_scope(space):
                    continue
                service = c.get("services", space, backend["name"])
                if not service:
                    out.append((obj, rule, {**backend, "ns": space}, "missing"))
                    continue
                ports, port = service["spec"].get("ports") or [], backend.get("port")
                if port is not None and ports and not any(str(p["port"]) == str(port) or p.get("name") == port for p in ports):
                    out.append((obj, rule, {**backend, "ns": space}, "port"))
    return out
