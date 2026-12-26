"""The dashboard: a small web server and a loop that scans the cluster again and again. Only the standard library is used."""

from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import os
import secrets
import socket
import ssl
import sys
import threading
import time
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .cluster import Cluster, ConnectionProblem, LiveReader, redact
from .engine import scan
from .history import History
from .models import AREAS, catalog, clean
from .report import to_html, to_json, to_markdown
from .views import View

STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8"), "/icon.svg": ("icon.svg", "image/svg+xml"),
          "/saira.woff2": ("saira.woff2", "font/woff2")}
PUBLIC = {"/app.css", "/icon.svg", "/saira.woff2"}  # the login page needs them
RANGES = {"1h": 3600, "6h": 6 * 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400, "90d": 90 * 86400}


def default_data_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or (os.environ.get("LOCALAPPDATA") if os.name == "nt" else None)
    return (Path(base) if base else Path.home() / ".local" / "share") / "superx"


def load_token(folder: Path) -> str:
    """The access token survives a restart, so bookmarks and open browsers keep working."""
    path = folder / "token"
    if path.exists():
        saved = path.read_text("utf-8").strip()
        if saved:
            return saved
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    token = secrets.token_urlsafe(24)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
        handle.write(token + "\n")
    return token


def machine_addresses() -> list:
    """Addresses of this computer that other computers can use."""
    found = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))  # UDP: nothing is sent, the system only picks the outgoing address
            found.append(probe.getsockname()[0])
    except OSError:
        pass
    try:
        found += [info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)]
    except OSError:
        pass
    return [a for a in dict.fromkeys(found) if not a.startswith("127.")]


class Monitor:
    """Scans the cluster every `interval` seconds and keeps the newest result."""

    def __init__(self, history, make_reader=None, snapshot=None, namespaces=(), interval=60, retention_days=30, custom=True, scan_options=None):
        self.history, self.make_reader, self.snapshot = history, make_reader, snapshot
        self.namespaces, self.interval, self.retention = list(namespaces), interval, retention_days * 86400
        self.custom, self.options = custom, scan_options or {}
        self.view, self.cluster_id, self.scan_id = None, "", 0
        self.error = None
        self.last_try = self.next_scan = self.duration = 0.0
        self.scanning = False
        self.lock = threading.Lock()       # protects the lazy caches inside View and Cluster
        self.wake, self.stop = threading.Event(), threading.Event()

    def _read(self) -> Cluster:
        if self.snapshot:
            return Cluster.load(self.snapshot)
        reader = self.make_reader()
        # Known before the first request, so that a failed first scan is recorded for the right cluster.
        self.cluster_id = f"{reader.context}@{reader.configuration.host}"
        return reader.collect(self.namespaces, custom=self.custom)

    def scan_once(self) -> None:
        self.scanning, started = True, time.time()
        self.last_try = started
        try:
            cluster = self._read()
            self.cluster_id = f"{cluster.meta.get('context')}@{cluster.meta.get('server')}"
            report = scan(cluster, **self.options)
            scan_id = self.history.record(self.cluster_id, started, report)
            view = View(cluster, report, self.history.first_seen(self.cluster_id))
            self.view, self.scan_id, self.error = view, scan_id, None
            self.history.prune(started - self.retention)
        except ConnectionProblem as problem:
            self._failed(started, {"message": str(problem), "hint": problem.hint})
        except Exception as problem:  # the loop must survive every error, and the dashboard shows it
            self._failed(started, {"message": f"The scan failed: {type(problem).__name__}: {problem}", "hint": "superX tries again at the next interval."})
        finally:
            self.duration, self.scanning = time.time() - started, False

    def _failed(self, when, error):
        self.error = error
        if self.cluster_id:
            self.history.record_error(self.cluster_id, when, error["message"])

    def run(self) -> None:
        while not self.stop.is_set():
            self.wake.clear()
            self.scan_once()
            if self.snapshot:
                self.next_scan = 0
                self.wake.wait()
                continue
            self.next_scan = time.time() + self.interval
            self.wake.wait(self.interval)

    def trigger(self) -> None:
        if not self.scanning:
            self.wake.set()

    def close(self) -> None:
        self.stop.set()
        self.wake.set()

    # -- answers for the API ---------------------------------------------------
    def state(self) -> dict:
        view = self.view
        out = {"superx": __version__, "scanId": self.scan_id, "scanning": self.scanning, "error": self.error, "interval": self.interval,
               "now": time.time(), "lastTry": self.last_try, "nextScan": self.next_scan, "duration": round(self.duration, 2),
               "snapshot": bool(self.snapshot), "ready": view is not None}
        if view:
            meta, report = view.c.meta, view.report
            out.update(cluster={"context": meta.get("context"), "server": meta.get("server"), "version": meta.get("version"),
                                "collected": meta.get("collectedAt"), "scope": meta.get("selected") or []},
                       platform=vars(report.platform), broken=report.broken, score=view.score, severities=report.by_severity(), objects=report.counts, menus=view.menus(),
                       namespaces=sorted(n["metadata"]["name"] for n in view.c.list("namespaces")) or
                       sorted({p["metadata"].get("namespace") for p in view.c.list("pods")}),
                       notChecked=report.skipped, unreadable=report.unreadable)
        return out

    def log(self, ns, pod, container, previous, lines) -> dict:
        view = self.view
        if f"pods/{ns}/{pod}" not in view.refs:
            return {"lines": [], "error": "This Pod was not in the last scan."}
        saved = view.c._logs.get(f"{ns}/{pod}/{container}")
        if self.snapshot:
            return {"lines": [clean(x) for x in saved or []], "error": None if saved else "The snapshot has no log for this container."}
        text, error = view.c._reader(ns, pod, container, lines, (previous,))
        return {"lines": [clean(redact(x)) for x in text.splitlines()], "error": redact(error) or None}


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version = "superX", ""
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, *args):
        pass  # request lines can contain the token

    # -- access ---------------------------------------------------------------
    @property
    def cookie_name(self):
        return f"superx_{self.server.server_address[1]}"

    def allowed(self) -> bool:
        token = self.server.token
        if not token:
            return True
        header = self.headers.get("Authorization", "")
        if header.startswith("Bearer ") and hmac.compare_digest(header[7:].encode(), token.encode()):
            return True
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get(self.cookie_name)
        except CookieError:
            return False
        return bool(cookie) and hmac.compare_digest(cookie.value.encode(), self.server.session.encode())

    def reply(self, status, body, kind="application/json; charset=utf-8", headers=()):
        if not isinstance(body, bytes):
            body = (body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)).encode()
        packed = len(body) > 1000 and not kind.startswith("font") and "gzip" in self.headers.get("Accept-Encoding", "")
        if packed:
            body = gzip.compress(body, 5)
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        if packed:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Cache-Control", "max-age=86400" if kind.startswith("font") else "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; "
                                                    "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def static(self, path):
        name, kind = STATIC[path]
        self.reply(200, resources.files(__package__).joinpath("web", name).read_bytes(), kind)

    def sign_in(self, token) -> bool:
        if not self.server.token or not hmac.compare_digest(token.encode(), self.server.token.encode()):
            return False
        secure = "; Secure" if self.server.tls else ""
        self.reply(303, b"", "text/plain", [
            ("Location", "/"), ("Set-Cookie", f"{self.cookie_name}={self.server.session}; Path=/; HttpOnly; SameSite=Strict; Max-Age=2592000{secure}")])
        return True

    # -- requests -------------------------------------------------------------
    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[-1] for k, v in parse_qs(url.query).items()}
        if url.path == "/healthz":
            return self.reply(200, {"ok": True})
        if url.path == "/" and "token" in query and self.sign_in(query["token"]):
            return None
        if url.path in PUBLIC:
            return self.static(url.path)
        if not self.allowed():
            if url.path == "/":
                page = resources.files(__package__).joinpath("web", "login.html").read_text("utf-8")
                wrong = '<p class="wrong" role="alert">This token is not correct. Copy it again from the machine that runs superX.</p>'
                return self.reply(401, page.replace("<!--message-->", wrong if "wrong" in query or "token" in query else ""), "text/html; charset=utf-8")
            return self.reply(401, {"error": "Sign in first."})
        if url.path in STATIC:
            return self.static(url.path)
        if url.path.startswith("/api/"):
            return self.api(url.path[5:], query)
        return self.reply(404, {"error": "This page does not exist."})

    do_HEAD = do_GET

    def do_POST(self):
        size = self.headers.get("Content-Length", "0")
        if not size.isdigit() or int(size) > 4096:
            self.close_connection = True
            return self.reply(413, {"error": "The request is too large."})
        body = self.rfile.read(int(size)).decode("utf-8", "replace")
        if self.path == "/login":
            if self.sign_in(parse_qs(body).get("token", [""])[-1].strip()):
                return None
            time.sleep(0.5)
            return self.reply(303, b"", "text/plain", [("Location", "/?wrong=1")])
        # The header cannot be set by a form on another website.
        if not self.allowed() or self.headers.get("X-SuperX") != "1":
            return self.reply(401, {"error": "Sign in first."})
        if self.path == "/api/scan":
            self.server.monitor.trigger()
            return self.reply(202, {"ok": True})
        return self.reply(404, {"error": "This action does not exist."})

    def api(self, name, query):
        monitor = self.server.monitor
        view, cluster = monitor.view, monitor.cluster_id
        if name == "state":
            with monitor.lock:
                return self.reply(200, monitor.state())
        if name == "checks":
            return self.reply(200, {"areas": AREAS, "checks": [
                {"id": k.id, "area": k.area, "title": k.title, "severity": str(k.severity), "what": k.what, "how": k.how, "causes": k.causes,
                 "diagnose": k.diagnose, "fix": k.fix, "verify": k.verify, "docs": k.docs} for k in catalog().values()]})
        if name == "history":
            now = time.time()
            since = now - RANGES.get(query.get("range"), 86400)
            # A young history fills the whole chart instead of a small corner on the right.
            since = max(since, min(monitor.history.started(cluster) or now, now - 600))
            return self.reply(200, {"since": since, "until": now, "scans": monitor.history.series(cluster, since),
                                    "issues": monitor.history.issues(cluster, since)})
        if name == "history/scan":
            old = monitor.history.report(cluster, int(query["id"])) if query.get("id", "").isdigit() else None
            return self.reply(200, old) if old else self.reply(404, {"error": "This scan is no longer stored."})
        if view is None:
            return self.reply(503, {"error": "The first scan has not finished yet."})
        with monitor.lock:
            if name == "findings":
                return self.reply(200, {"findings": view.findings})
            if name == "fleet":
                return self.reply(200, view.fleet())
            if name == "path":
                found = view.paths.focus(query.get("ref", ""))
                return self.reply(200, found) if found else self.reply(404, {"error": "There is no traffic path for this object."})
            if name == "paths":
                return self.reply(200, {"rows": view.paths.overview(), "platform": vars(view.report.platform)})
            if name == "map":
                return self.reply(200, view.map(query.get("ns", "default")))
            if name == "search":
                return self.reply(200, {"results": view.search(query.get("q", ""))})
            if name == "table":
                found = view.table(query.get("id", ""))
                return self.reply(200, found) if found else self.reply(404, {"error": "This type is not in the last scan."})
            if name == "object":
                found = view.detail(query.get("ref", ""))
                return self.reply(200, found) if found else self.reply(404, {"error": "This object was not in the last scan. It may have been deleted."})
        if name == "log":
            lines = min(int(query["lines"]), 2000) if query.get("lines", "").isdigit() else 200
            return self.reply(200, monitor.log(query.get("ns", ""), query.get("pod", ""), query.get("container", ""), query.get("previous") == "1", lines))
        if name == "report":
            writer, kind, ending = {"json": (to_json, "application/json", "json"), "markdown": (to_markdown, "text/markdown", "md")}.get(
                query.get("format"), (to_html, "text/html", "html"))
            return self.reply(200, writer(view.report), f"{kind}; charset=utf-8", [("Content-Disposition", f'attachment; filename="superx-report.{ending}"')])
        return self.reply(404, {"error": "This page does not exist."})


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, monitor, token=None, certificate=None):
        self.monitor, self.token, self.tls = monitor, token, bool(certificate)
        # The cookie holds a value made from the token, not the token itself.
        self.session = hashlib.sha256(f"superx-session:{token}".encode()).hexdigest()
        self.context = None
        if certificate:
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.context.load_cert_chain(*certificate)
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        super().__init__(address, Handler)

    def finish_request(self, request, client_address):
        # The TLS handshake runs in the thread of this connection, so a slow client cannot block the others.
        if self.context:
            request.settimeout(Handler.timeout)
            request = self.context.wrap_socket(request, server_side=True)
        super().finish_request(request, client_address)

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError, ssl.SSLError)):
            super().handle_error(request, client_address)


def serve(args, namespaces, scan_options) -> int:
    folder = Path(args.data_dir).expanduser() if args.data_dir else default_data_dir()
    token = None if args.no_auth else args.token or os.environ.get("SUPERX_TOKEN") or load_token(folder)

    def reader():
        return LiveReader(args.kubeconfig, args.context, args.in_cluster, args.timeout)
    if args.from_snapshot:
        Cluster.load(args.from_snapshot)  # report a wrong file now and not later
    history = History(folder / "history.db")
    monitor = Monitor(history, reader, args.from_snapshot, namespaces, args.interval, args.retention, not args.no_custom, scan_options)
    certificate = (args.tls_cert, args.tls_key) if args.tls_cert else None
    try:
        server = Server((args.host, args.port), monitor, token, certificate)
    except OSError as problem:
        history.close()
        raise OSError(f"cannot listen on {args.host}:{args.port}: {problem.strerror or problem}. Choose another port with --port.") from problem

    scheme, port = "https" if certificate else "http", server.server_address[1]
    everywhere = args.host in ("0.0.0.0", "::", "")
    hosts = ["localhost", *machine_addresses()] if everywhere else [args.host]
    suffix = f"/?token={token}" if token else "/"
    print(f"superX {__version__} dashboard, a new scan every {args.interval} seconds\n")
    for host in hosts:
        print(f"  {scheme}://{f'[{host}]' if ':' in host else host}:{port}{suffix}")
    print(f"\n  history   {folder / 'history.db'} ({args.retention} days)")
    if not token:
        print("  WARNING   --no-auth: everybody who can reach this port sees your cluster.")
    elif everywhere and not certificate:
        print("  security  The token is needed to sign in. The connection is not encrypted. Use --tls-cert and --tls-key in shared networks.")
    print("  stop      Ctrl+C\n", flush=True)

    worker = threading.Thread(target=monitor.run, name="superx-scan", daemon=True)
    worker.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        monitor.close()
        server.server_close()
        worker.join(5)
        history.close()
    return 0
