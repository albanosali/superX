"""Reads the cluster (only GET requests) or a saved snapshot."""

from __future__ import annotations

import gzip
import ipaddress
import json
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse
from urllib.request import getproxies

from . import __version__
from .refs import read_refs
from .routing import read_routing

# name -> (path before the namespace part, plural, namespaced, optional)
RESOURCES = {
    "nodes": ("/api/v1", "nodes", False, False),
    "namespaces": ("/api/v1", "namespaces", False, False),
    "pods": ("/api/v1", "pods", True, False),
    "services": ("/api/v1", "services", True, False),
    "events": ("/api/v1", "events", True, False),
    "configmaps": ("/api/v1", "configmaps", True, False),
    "secrets": ("/api/v1", "secrets", True, False),
    "serviceaccounts": ("/api/v1", "serviceaccounts", True, False),
    "persistentvolumeclaims": ("/api/v1", "persistentvolumeclaims", True, False),
    "persistentvolumes": ("/api/v1", "persistentvolumes", False, False),
    "resourcequotas": ("/api/v1", "resourcequotas", True, False),
    "endpointslices": ("/apis/discovery.k8s.io/v1", "endpointslices", True, False),
    "deployments": ("/apis/apps/v1", "deployments", True, False),
    "replicasets": ("/apis/apps/v1", "replicasets", True, False),
    "statefulsets": ("/apis/apps/v1", "statefulsets", True, False),
    "daemonsets": ("/apis/apps/v1", "daemonsets", True, False),
    "jobs": ("/apis/batch/v1", "jobs", True, False),
    "cronjobs": ("/apis/batch/v1", "cronjobs", True, False),
    "horizontalpodautoscalers": ("/apis/autoscaling/v2", "horizontalpodautoscalers", True, False),
    "poddisruptionbudgets": ("/apis/policy/v1", "poddisruptionbudgets", True, False),
    "ingresses": ("/apis/networking.k8s.io/v1", "ingresses", True, False),
    "ingressclasses": ("/apis/networking.k8s.io/v1", "ingressclasses", False, False),
    "networkpolicies": ("/apis/networking.k8s.io/v1", "networkpolicies", True, False),
    "storageclasses": ("/apis/storage.k8s.io/v1", "storageclasses", False, False),
    "volumeattachments": ("/apis/storage.k8s.io/v1", "volumeattachments", False, False),
    "leases": ("/apis/coordination.k8s.io/v1", "leases", True, False),
    "apiservices": ("/apis/apiregistration.k8s.io/v1", "apiservices", False, False),
    "validatingwebhookconfigurations": (
        "/apis/admissionregistration.k8s.io/v1", "validatingwebhookconfigurations", False, False),
    "mutatingwebhookconfigurations": (
        "/apis/admissionregistration.k8s.io/v1", "mutatingwebhookconfigurations", False, False),
    "certificatesigningrequests": (
        "/apis/certificates.k8s.io/v1", "certificatesigningrequests", False, False),
    "clusterrolebindings": ("/apis/rbac.authorization.k8s.io/v1", "clusterrolebindings", False, False),
    "rolebindings": ("/apis/rbac.authorization.k8s.io/v1", "rolebindings", True, False),
    # Shown in the dashboard, no check reads them
    "roles": ("/apis/rbac.authorization.k8s.io/v1", "roles", True, False),
    "clusterroles": ("/apis/rbac.authorization.k8s.io/v1", "clusterroles", False, False),
    "limitranges": ("/api/v1", "limitranges", True, False),
    "priorityclasses": ("/apis/scheduling.k8s.io/v1", "priorityclasses", False, False),
    "csidrivers": ("/apis/storage.k8s.io/v1", "csidrivers", False, False),
    # Installed only when the add-on is there
    "gatewayclasses": ("/apis/gateway.networking.k8s.io/v1", "gatewayclasses", False, True),
    "gateways": ("/apis/gateway.networking.k8s.io/v1", "gateways", True, True),
    "httproutes": ("/apis/gateway.networking.k8s.io/v1", "httproutes", True, True),
    "openshiftroutes": ("/apis/route.openshift.io/v1", "routes", True, True),  # served by an extension API, not by a CRD
}

# Only names and labels are requested for these. superX never downloads their content.
METADATA_ONLY = {"configmaps", "secrets"}
CRD_PATH = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions"
METADATA_ACCEPT = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
SYSTEM_NAMESPACE = "kube-system"

_SECRET_PATTERNS = [
    re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"),
    re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
]
_KEY_VALUE = re.compile(
    r"(?i)([\w.-]*(?:password|passwd|pwd|secret(?!s?[_-]?(?:ref|name|key[_-]?ref))|token|api[_-]?key|access[_-]?key)[\w.-]*[\"']?\s*[=:]\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^\s,;&]+)")
_URL_LOGIN = re.compile(r"(://[^/\s:@]*:)[^@\s/]+@")


class ConnectionProblem(Exception):
    """The API server did not answer. `reason` is a short code, `hint` a repair step."""

    def __init__(self, reason: str, message: str, hint: str):
        super().__init__(message)
        self.reason, self.hint = reason, hint


def redact(text: str) -> str:
    """Hide things that look like passwords or tokens."""
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub("[hidden]", text)
    text = _KEY_VALUE.sub(r"\1[hidden]", text)
    return _URL_LOGIN.sub(r"\1[hidden]@", text)


def parse_time(value) -> datetime | None:
    """None also for a value that is no time, for example one that a support bundle has hidden."""
    try:
        when = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", value).replace("Z", "+00:00"))
    except (ValueError, TypeError, AttributeError):
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def _slim(obj: dict) -> dict:
    """Drop what no check needs, above all the values of environment variables."""
    meta = obj.get("metadata", {})
    meta.pop("managedFields", None)
    (meta.get("annotations") or {}).pop("kubectl.kubernetes.io/last-applied-configuration", None)
    spec = obj.get("spec") or {}
    if isinstance(spec.get("tls"), dict):  # an OpenShift Route can hold its private key
        for part in ("key", "certificate", "caCertificate", "destinationCACertificate"):
            spec["tls"].pop(part, None)
    for rule in spec.get("rules") or []:  # an HTTPRoute can add a header with a password
        for item in (rule.get("filters") or []) + [f for b in rule.get("backendRefs") or [] for f in b.get("filters") or []]:
            for part in ("requestHeaderModifier", "responseHeaderModifier"):
                for header in [h for action in ("set", "add") for h in (item.get(part) or {}).get(action) or []]:
                    header["value"] = "[hidden]"
    template = (spec.get("jobTemplate", {}).get("spec", {}) or spec).get("template") or {}
    for pod_spec in (spec, template.get("spec") or {}):
        for group in ("containers", "initContainers", "ephemeralContainers"):
            for container in pod_spec.get(group) or []:
                for env in container.get("env") or []:
                    if "value" in env:
                        env["value"] = "[hidden]"
                for part in ("command", "args"):
                    if container.get(part):
                        container[part] = [redact(str(a)) for a in container[part]]
    return obj


def _slim_crd(crd: dict) -> dict:
    """The schemas are large and no check needs them."""
    for version in crd["spec"].get("versions") or []:
        version["statusSubresource"] = "status" in (version.get("subresources") or {})
        for name in ("schema", "subresources", "additionalPrinterColumns", "selectableFields"):
            version.pop(name, None)
    webhook = ((crd["spec"].get("conversion") or {}).get("webhook") or {}).get("clientConfig") or {}
    webhook.pop("caBundle", None)
    return crd


def _redact_all(value):
    if isinstance(value, dict):
        return {k: _redact_all(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_all(v) for v in value]
    return redact(value) if isinstance(value, str) else value


def _slim_custom(obj: dict, crd: dict) -> dict:
    """Keep what tells the health of an object. The spec can contain passwords, so only two switches of it stay."""
    meta = obj["metadata"]
    changes = [m.get("time") for m in meta.get("managedFields") or [] if m.get("subresource") != "status" and "f:spec" in (m.get("fieldsV1") or {})]
    spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
    out = {
        "_crd": crd["metadata"]["name"], "kind": crd["spec"]["names"]["kind"],
        "metadata": {k: meta[k] for k in ("name", "namespace", "uid", "generation", "creationTimestamp", "deletionTimestamp", "finalizers",
                                          "ownerReferences", "labels") if k in meta},
        "spec": {k: spec[k] for k in ("suspend", "paused") if isinstance(spec.get(k), bool)},
    }
    if isinstance(obj.get("status"), dict):
        out["status"] = _redact_all(obj["status"])
    if isinstance(obj.get("summary"), dict):
        out["summary"] = obj["summary"]
    routing = read_routing(crd["spec"]["group"], out["kind"], spec)
    if routing:
        out["_routing"] = routing
    refs = read_refs(crd["spec"]["group"], out["kind"], spec)
    if refs:
        out["_refs"] = refs
    if changes:
        out["_specChanged"] = max(filter(None, changes), default=None)
    return out


class Cluster:
    """The state of a cluster at one moment. All checks read from here."""

    def __init__(self, data=None, errors=None, meta=None, logs=None):
        self.data = data or {}
        self.errors = errors or {}
        self.meta = meta or {}
        self._logs = logs or {}
        self.log_errors = {}
        self._reader = None
        self._index = {}

    # -- access ---------------------------------------------------------------
    def has(self, resource: str) -> bool:
        return resource in self.data

    def list(self, resource: str) -> list:
        return self.data.get(resource, [])

    def get(self, resource: str, namespace, name: str):
        if resource not in self._index:
            self._index[resource] = {
                (o["metadata"].get("namespace"), o["metadata"]["name"]): o for o in self.list(resource)}
        return self._index[resource].get((namespace, name))

    @property
    def now(self) -> datetime:
        return parse_time(self.meta.get("collectedAt")) or datetime.now(timezone.utc)

    def age(self, value) -> float:
        """Seconds since a timestamp. 0 if there is none."""
        when = parse_time(value)
        return (self.now - when).total_seconds() if when else 0.0

    def in_scope(self, namespace) -> bool:
        """False when the user limited the scan and this namespace was not read."""
        read = self.meta.get("namespaces")
        return not read or namespace in read

    # -- logs -----------------------------------------------------------------
    def logs(self, namespace: str, pod: str, container: str, lines: int = 15) -> list:
        name = f"{namespace}/{pod}/{container}"
        if name not in self._logs:
            text, error = self._reader(namespace, pod, container, lines) if self._reader else ("", "")
            if error:
                self.log_errors[name] = redact(error)
            self._logs[name] = [redact(line) for line in text.splitlines()[-lines:]]
        return self._logs[name]

    # -- snapshot -------------------------------------------------------------
    def save(self, path: str) -> None:
        payload = {"superx": 1, "meta": self.meta, "errors": self.errors, "data": self.data, "logs": self._logs}
        opener = gzip.open if str(path).endswith(".gz") else open
        with opener(path, "wt", encoding="utf-8") as handle:
            json.dump(payload, handle)

    @classmethod
    def load(cls, path: str) -> "Cluster":
        from .bundle import Bundle, is_bundle

        if is_bundle(path):
            return Bundle(path).read()
        opener = gzip.open if str(path).endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8") as handle:
            payload = json.load(handle)
        if not isinstance(payload, dict) or payload.get("superx") != 1:
            raise ValueError(f"{path} is not a superX snapshot")
        return cls(payload["data"], payload["errors"], payload["meta"], payload.get("logs"))


def bypass_proxy(host: str, no_proxy: str) -> bool:
    """NO_PROXY rules as kubectl uses them: names, suffixes, addresses and CIDR ranges."""
    for rule in (r.strip().lower() for r in no_proxy.split(",")):
        if not rule:
            continue
        name = rule.lstrip(".")
        if rule == "*" or host.lower() == name or host.lower().endswith("." + name):
            return True
        try:
            if ipaddress.ip_address(host) in ipaddress.ip_network(rule, strict=False):
                return True
        except ValueError:
            continue
    return host in ("localhost", "::1") or host.startswith("127.")


def explain_connection_error(exc: Exception, server: str = "", proxied: bool = False) -> ConnectionProblem:
    text = str(exc)
    low = text.lower()
    where = f" ({server})" if server else ""
    rules = [
        ("certificate has expired", "certificate-expired",
         "The certificate of the API server has expired. On a control plane node run "
         "`sudo kubeadm certs check-expiration`, then `sudo kubeadm certs renew all`."),
        ("certificate verify failed", "certificate-untrusted",
         "The certificate is not signed by the CA in your kubeconfig. The cluster was probably created again. "
         "Get a new kubeconfig (kind: `kind export kubeconfig --name <cluster>`)."),
        ("refused", "refused",
         "The machine answers, but nothing listens on this port. kube-apiserver is down, or the port is wrong. "
         "With kind, run `docker ps -a` and check that the control plane container is running."),
        ("name or service not known", "dns", "The host name of the API server cannot be resolved. Check the `server:` line in the kubeconfig."),
        ("nodename nor servname", "dns", "The host name of the API server cannot be resolved. Check the `server:` line in the kubeconfig."),
        ("failed to resolve", "dns", "The host name of the API server cannot be resolved. Check the `server:` line in the kubeconfig."),
        ("timed out", "timeout",
         "No answer in time. Check the VPN, the firewall and the load balancer in front of port 6443."),
        ("no route to host", "timeout", "There is no network path to the API server. Check the VPN and the routes."),
    ]
    if proxied and "certificate" not in low:
        name = urlparse(server).hostname or "<api-server>"
        return ConnectionProblem(
            "proxy", f"Cannot reach the API server{where} through the HTTP proxy of your shell",
            f"Add the API server to NO_PROXY: `export NO_PROXY=$NO_PROXY,127.0.0.1,localhost,{name}` "
            "(and the same for no_proxy in lower case).")
    for needle, reason, hint in rules:
        if needle in low:
            return ConnectionProblem(reason, f"Cannot reach the API server{where}: {reason}", hint)
    return ConnectionProblem("unknown", f"Cannot reach the API server{where}: {text[:300]}",
                             "Run `kubectl cluster-info` with the same kubeconfig and compare the error.")


class LiveReader:
    """Collects a Cluster through the Kubernetes API."""

    def __init__(self, kubeconfig=None, context=None, in_cluster=False, timeout=20):
        from kubernetes import client, config
        from kubernetes.config.config_exception import ConfigException

        self.timeout = timeout
        self.context = context or ""
        configuration = client.Configuration()
        try:
            if in_cluster:
                config.load_incluster_config(client_configuration=configuration)
                self.context = "in-cluster"
            else:
                config.load_kube_config(config_file=kubeconfig, context=context, client_configuration=configuration)
                if not context:
                    self.context = config.list_kube_config_contexts(config_file=kubeconfig)[1]["name"]
        except (ConfigException, OSError) as exc:
            raise ConnectionProblem(
                "kubeconfig", f"Cannot load the kubeconfig: {str(exc).strip()}",
                "Check KUBECONFIG and `kubectl config get-contexts`, or give the file with --kubeconfig. "
                "Inside a Pod use --in-cluster.") from exc
        self.configuration = configuration
        self.http = self._pool(configuration)

    def _pool(self, configuration):
        """Our own connection pool: the generated client changes its internals between releases."""
        import urllib3

        self.proxied = False
        options = {
            "cert_reqs": "CERT_REQUIRED" if configuration.verify_ssl else "CERT_NONE",
            "ca_certs": configuration.ssl_ca_cert, "cert_file": configuration.cert_file,
            "key_file": configuration.key_file, "retries": urllib3.Retry(1, redirect=0), "maxsize": 4,
        }
        if getattr(configuration, "ca_cert_data", None):
            options["ca_cert_data"] = configuration.ca_cert_data
        if getattr(configuration, "tls_server_name", None):
            options["server_hostname"] = configuration.tls_server_name
            options["assert_hostname"] = configuration.tls_server_name
        if not configuration.verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        proxy = getattr(configuration, "proxy", None) or getproxies().get(urlparse(configuration.host).scheme)
        if proxy and not bypass_proxy(urlparse(configuration.host).hostname or "", getproxies().get("no", "")):
            self.proxied = True
            return urllib3.ProxyManager(proxy, proxy_headers=getattr(configuration, "proxy_headers", None), **options)
        return urllib3.PoolManager(**options)

    def _get(self, path: str, query=(), accept="application/json") -> tuple:
        headers = {"Accept": accept, "User-Agent": f"superx/{__version__}"}
        for name in ("authorization", "BearerToken"):  # the name depends on the client release
            token = self.configuration.get_api_key_with_prefix(name)
            if token:
                headers["Authorization"] = token
                break
        response = self.http.request("GET", self.configuration.host.rstrip("/") + path, fields=list(query),
                                     headers=headers, timeout=self.timeout)
        return response.status, response.data

    def _list(self, path: str, accept: str = "application/json", slim=_slim) -> tuple:
        items, token = [], None
        while True:
            query = [("limit", "500")] + ([("continue", token)] if token else [])
            status, body = self._get(path, query, accept)
            if status == 410 and token:  # the page token expired, so start again without paging
                items, token = [], None
                status, body = self._get(path, [], accept)
            if status != 200:
                return status, []
            page = json.loads(body)
            items += [slim(item) for item in page.get("items") or []]
            token = page.get("metadata", {}).get("continue")
            if not token:
                return 200, items

    def _certificate_expiry(self):
        """Expiry date of the API server certificate, or None if it cannot be read."""
        url = urlparse(self.configuration.host)
        if url.scheme != "https" or not self.configuration.ssl_ca_cert:
            return None
        try:
            context = ssl.create_default_context(cafile=self.configuration.ssl_ca_cert)
            context.check_hostname = False
            with socket.create_connection((url.hostname, url.port or 443), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname=url.hostname) as tls:
                    seconds = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
                    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()
        except (OSError, KeyError, ValueError):
            return None

    def custom_resource_definitions(self) -> list:
        import urllib3

        try:
            status, crds = self._list(CRD_PATH, slim=_slim_crd)
        except (urllib3.exceptions.HTTPError, OSError) as exc:
            raise explain_connection_error(exc, self.configuration.host, self.proxied) from exc
        if status != 200:
            raise ValueError(f"cannot list the CRDs: HTTP {status}")
        return crds

    def _custom_resources(self, namespaces, data, errors, progress) -> dict:
        """Find every CRD, then read every object of every CRD."""
        import urllib3

        failures, versions, objects = {}, {}, []
        try:
            status, crds = self._list(CRD_PATH, slim=_slim_crd)
        except (urllib3.exceptions.HTTPError, OSError, ValueError) as exc:
            errors["customresourcedefinitions"] = f"request failed: {type(exc).__name__}"
            return {}
        if status != 200:
            errors["customresourcedefinitions"] = "not allowed (RBAC)" if status == 403 else f"HTTP {status}"
            return {}
        for number, crd in enumerate(crds, 1):
            name, spec = crd["metadata"]["name"], crd["spec"]
            progress(f"custom resources {number}/{len(crds)} {name}")
            served = [v for v in spec["versions"] if v.get("served")]
            # The storage version needs no conversion, so it works even if the conversion webhook is down.
            version = next((v["name"] for v in served if v.get("storage")), served[0]["name"] if served else None)
            established = any(x.get("type") == "Established" and x.get("status") == "True" for x in (crd.get("status") or {}).get("conditions") or [])
            if not version or not established:
                failures[name] = "no version is served"
                continue
            versions[name] = version
            root = f"/apis/{spec['group']}/{version}"
            plural = spec["names"]["plural"]
            scoped = spec["scope"] == "Namespaced" and namespaces
            for path in [f"{root}/namespaces/{ns}/{plural}" for ns in namespaces] if scoped else [f"{root}/{plural}"]:
                try:
                    status, items = self._list(path, slim=lambda obj, crd=crd: _slim_custom(obj, crd))
                except (urllib3.exceptions.HTTPError, OSError, ValueError) as exc:
                    failures[name] = f"request failed: {type(exc).__name__}"
                    break
                if status != 200:
                    failures[name] = {403: "not allowed (RBAC)", 404: "not served"}.get(status, f"HTTP {status}")
                    break
                objects += items
        data["customresourcedefinitions"], data["customresources"] = crds, objects
        return {"customResourceErrors": failures, "customResourceVersions": versions}

    def collect(self, namespaces=None, progress=lambda text: None, custom=True) -> Cluster:
        import urllib3

        host = self.configuration.host
        progress("connecting")
        try:
            status, body = self._get("/version")
        except (urllib3.exceptions.HTTPError, OSError) as exc:
            raise explain_connection_error(exc, host, self.proxied) from exc
        if status == 401:
            raise ConnectionProblem(
                "unauthorized", f"The API server ({host}) does not accept your login (401)",
                "The token or client certificate is wrong or has expired. Log in again, or copy a new kubeconfig "
                "(kubeadm: /etc/kubernetes/admin.conf, kind: `kind export kubeconfig`).")
        if status not in (200, 403):
            raise ConnectionProblem("http", f"The API server ({host}) answered with HTTP {status}",
                                    "Run `kubectl get --raw='/readyz?verbose'` and look for failed checks.")
        version = json.loads(body).get("gitVersion", "") if status == 200 else ""
        read = sorted({*namespaces, SYSTEM_NAMESPACE}) if namespaces else []

        data, errors = {}, {}
        for resource, (group, plural, namespaced, optional) in RESOURCES.items():
            progress(resource)
            accept = METADATA_ACCEPT if resource in METADATA_ONLY else "application/json"
            paths = [f"{group}/namespaces/{ns}/{plural}" for ns in read] if namespaced and read else [f"{group}/{plural}"]
            result = []
            try:
                for path in paths:
                    status, items = self._list(path, accept)
                    if status != 200:
                        break
                    result += items
            except (urllib3.exceptions.HTTPError, OSError, ValueError) as exc:
                errors[resource] = f"request failed: {type(exc).__name__}"
                continue
            if status == 200:
                data[resource] = result
            elif not (optional and status == 404):
                errors[resource] = {403: "not allowed (RBAC)", 404: "not served by this cluster"}.get(
                    status, f"HTTP {status}")

        try:
            ready_status, ready = self._get("/readyz", [("verbose", "")])
        except (urllib3.exceptions.HTTPError, OSError):
            ready_status, ready = 0, b""
        ready = ready.decode("utf-8", "replace") if isinstance(ready, bytes) else str(ready)
        meta = {
            "context": self.context, "server": host, "version": version,
            "collectedAt": datetime.now(timezone.utc).isoformat(), "namespaces": read,
            "selected": sorted(namespaces or []), "readyzStatus": ready_status, "readyz": ready.splitlines(),
            "certificateExpiry": self._certificate_expiry(),
        }
        if custom:
            meta.update(self._custom_resources(read, data, errors, progress))
        cluster = Cluster(data, errors, meta)
        cluster._reader = self._read_log
        return cluster

    def _read_log(self, namespace, pod, container, lines, order=(True, False)) -> tuple:
        """(text, error). The previous container comes first, because it holds the reason of a crash."""
        import urllib3

        path = f"/api/v1/namespaces/{namespace}/pods/{pod}/log"
        query = [("container", container), ("tailLines", str(lines)), ("limitBytes", "65536")]
        error = ""
        for previous in order:
            extra = [("previous", "true")] if previous else []
            try:
                status, body = self._get(path, query + extra)
            except (urllib3.exceptions.HTTPError, OSError) as exc:
                return "", type(exc).__name__
            if status == 200 and body.strip():
                text = body.decode("utf-8", "replace")
                if not text.startswith("unable to retrieve container logs"):
                    return text, ""
                error = "the container runtime no longer has this log"
            elif status != 200:
                try:
                    error = json.loads(body).get("message", "")
                except ValueError:
                    error = f"HTTP {status}"
        return "", error
