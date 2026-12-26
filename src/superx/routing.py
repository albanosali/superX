"""Reads the routing part of custom resources such as Traefik IngressRoute, Contour HTTPProxy and Istio VirtualService.

superX does not keep the spec of custom resources, because it can contain passwords. For the route types below it keeps
only what this module picks: hosts, paths, ports and the names of Services, Gateways and TLS Secrets.

A result looks like this:
  {"role": "route", "hosts": [...], "tls": "secret", "entries": ["web"], "parents": [{"kind", "ns", "name", "section", "port"}],
   "rules": [{"match": "/", "backends": [{"kind", "ns", "name", "port", "weight"}]}]}
  {"role": "gateway", "listeners": [{"name", "protocol", "port", "host", "tls"}]}
"""

from __future__ import annotations

GATEWAY_API = "gateway.networking.k8s.io"


def _list(value) -> list:
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _backend(name, port=None, ns=None, weight=None, kind="Service") -> dict:
    return {"kind": kind or "Service", "ns": ns, "name": str(name), "port": port, "weight": weight}


def _traefik(kind, spec):
    rules = []
    for route in _list(spec.get("routes")):
        rules.append({"match": str(route.get("match") or "everything"), "backends": [
            _backend(s.get("name"), s.get("port"), s.get("namespace"), s.get("weight"), s.get("kind")) for s in _list(route.get("services")) if s.get("name")]})
    return {"role": "route", "hosts": [], "tls": _dict(spec.get("tls")).get("secretName"), "secure": isinstance(spec.get("tls"), dict),
            "entries": [str(x) for x in spec.get("entryPoints") or []], "parents": [], "rules": rules}


def _contour(kind, spec):
    host = _dict(spec.get("virtualhost"))
    rules = []
    for route in _list(spec.get("routes")):
        match = [str(c.get("prefix") or c.get("exact") or c.get("regex")) for c in _list(route.get("conditions")) if c.get("prefix") or c.get("exact") or c.get("regex")]
        rules.append({"match": "".join(match) or "/", "backends": [_backend(s.get("name"), s.get("port"), None, s.get("weight")) for s in _list(route.get("services")) if s.get("name")]})
    services = _list(_dict(spec.get("tcpproxy")).get("services"))
    if services:
        rules.append({"match": "TCP", "backends": [_backend(s.get("name"), s.get("port"), None, s.get("weight")) for s in services if s.get("name")]})
    for include in _list(spec.get("includes")):
        match = [str(c.get("prefix")) for c in _list(include.get("conditions")) if c.get("prefix")]
        if include.get("name"):
            rules.append({"match": "".join(match) or "/", "backends": [_backend(include["name"], None, include.get("namespace"), None, "HTTPProxy")]})
    return {"role": "route", "hosts": [host["fqdn"]] if host.get("fqdn") else [], "tls": _dict(host.get("tls")).get("secretName"), "secure": bool(host.get("tls")),
            "entries": [], "parents": [], "rules": rules}


def _istio_service(kind, spec):
    parents = []
    for name in spec.get("gateways") or []:
        ns, _, short = str(name).rpartition("/")
        parents.append({"kind": "Gateway", "ns": ns or None, "name": short, "section": None, "port": None})
    rules = []
    for protocol in ("http", "tls", "tcp"):
        for block in _list(spec.get(protocol)):
            match = []
            for item in _list(block.get("match")):
                uri = _dict(item.get("uri"))
                match.append(str(uri.get("prefix") or uri.get("exact") or uri.get("regex") or (f"port {item['port']}" if item.get("port") else "special match")))
            backends = []
            for route in _list(block.get("route")):
                target = _dict(route.get("destination"))
                if target.get("host"):
                    name, ns = istio_host(str(target["host"]))
                    backends.append(_backend(name, _dict(target.get("port")).get("number"), ns, route.get("weight"), "Service" if name != target["host"] or "." not in name else "Host"))
            rules.append({"match": ", ".join(match) or ("/" if protocol == "http" else protocol.upper()), "backends": backends})
    return {"role": "route", "hosts": [str(x) for x in spec.get("hosts") or []], "tls": None, "secure": False, "entries": [], "parents": parents, "rules": rules}


def istio_host(host: str) -> tuple:
    """reviews, reviews.shop.svc.cluster.local or an outside name -> (Service name, namespace)"""
    parts = host.split(".")
    if len(parts) == 1:
        return host, None
    if len(parts) >= 3 and parts[2] == "svc":
        return parts[0], parts[1]
    return host, None


def _istio_gateway(kind, spec):
    listeners = []
    for server in _list(spec.get("servers")):
        port, tls = _dict(server.get("port")), _dict(server.get("tls"))
        listeners.append({"name": str(port.get("name") or port.get("number")), "protocol": str(port.get("protocol")), "port": port.get("number"),
                          "host": ", ".join(str(h).split("/")[-1] for h in server.get("hosts") or []) or "*", "tls": tls.get("credentialName")})
    return {"role": "gateway", "listeners": listeners}


def gateway_api_route(kind, spec) -> dict:
    parents = [{"kind": p.get("kind") or "Gateway", "ns": p.get("namespace"), "name": p.get("name"), "section": p.get("sectionName"), "port": p.get("port")}
               for p in _list(spec.get("parentRefs"))]
    rules = []
    for rule in _list(spec.get("rules")):
        matches = []
        for item in _list(rule.get("matches")):
            path, method = _dict(item.get("path")), item.get("method")
            text = path.get("value") or "/"
            if path.get("type") == "Exact":
                text = "exactly " + text
            if isinstance(method, dict):  # GRPCRoute
                text = "/".join(x for x in (method.get("service"), method.get("method")) if x) or "every call"
            elif method:
                text = f"{method} {text}"
            if item.get("headers"):
                text += " with header " + ", ".join(str(h.get("name")) for h in _list(item["headers"]))
            matches.append(text)
        redirect = next((f for f in _list(rule.get("filters")) if f.get("type") == "RequestRedirect"), None)
        rules.append({"match": " or ".join(matches) or ("/" if kind in ("HTTPRoute", "GRPCRoute") else kind.replace("Route", "")), "redirect": bool(redirect), "backends": [
            _backend(b.get("name"), b.get("port"), b.get("namespace"), b.get("weight"), b.get("kind")) for b in _list(rule.get("backendRefs")) if b.get("name")]})
    return {"role": "route", "hosts": [str(x) for x in spec.get("hostnames") or []], "tls": None, "secure": False, "entries": [], "parents": parents, "rules": rules}


READERS = {
    ("traefik.io", "IngressRoute"): _traefik, ("traefik.io", "IngressRouteTCP"): _traefik, ("traefik.io", "IngressRouteUDP"): _traefik,
    ("traefik.containo.us", "IngressRoute"): _traefik, ("traefik.containo.us", "IngressRouteTCP"): _traefik,
    ("projectcontour.io", "HTTPProxy"): _contour,
    ("networking.istio.io", "VirtualService"): _istio_service, ("networking.istio.io", "Gateway"): _istio_gateway,
    **{(GATEWAY_API, kind): gateway_api_route for kind in ("GRPCRoute", "TLSRoute", "TCPRoute", "UDPRoute")},
}
# A wrong backend is not visible in the status of these types, so superX has to look for it.
SILENT = {"IngressRoute", "IngressRouteTCP", "IngressRouteUDP", "VirtualService"}


def read_routing(group: str, kind: str, spec):
    reader = READERS.get((group, kind))
    if not reader or not isinstance(spec, dict):
        return None
    try:
        return reader(kind, spec)
    except (TypeError, ValueError, AttributeError, KeyError):
        return None  # an unknown version of the type; the object itself is still inspected
