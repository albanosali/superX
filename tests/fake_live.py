"""Behaves like `troubleshoot-live serve`: reads the bundle folder, writes a kubeconfig and answers the Kubernetes API over http.

It is used by the tests, because the real program needs kube-apiserver and etcd. The CI job `bundle` uses the real one.
Like the real API it gives new times and ids to the objects, refuses one object, and has an object of its own.
"""

import argparse
import json
import signal
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("command")
parser.add_argument("bundle")
parser.add_argument("--proxy-address")
parser.add_argument("--output-kubeconfig")
args = parser.parse_args()
root = Path(args.bundle) / "cluster-resources"
if (root / "refuse-to-start").exists():
    sys.exit("failed to prepare k8s environment: no such version")
assert "***HIDDEN***" not in "".join(p.read_text() for p in root.rglob("*.json"))
assert (Path(args.bundle) / "secrets").is_dir()
signal.signal(signal.SIGINT, lambda *_: sys.exit(0))


def load(name):
    files = [root / f"{name}.json"] if (root / f"{name}.json").exists() else sorted((root / name).glob("*.json"))
    out = []
    for file in files:
        content = json.loads(file.read_text())
        out += content["items"] if isinstance(content, dict) else content
    return out


def objects(path):
    plural = path.rsplit("/", 1)[-1]
    if plural == "customresourcedefinitions":
        return load("custom-resource-definitions")
    if path.startswith("/api/v1/") or "k8s.io/v1/" in path and "cluster.x" not in path or path.startswith(("/apis/apps/", "/apis/batch/")):
        items = load(plural)
        if plural == "namespaces":
            items.append({"metadata": {"name": "made-by-envtest"}})
        return [i for i in items if i["metadata"]["name"] != "reports"]  # one object that the API refused
    return load(f"custom-resources/{plural}.{path.split('/')[2]}")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        path = self.path.split("?")[0].removeprefix("/bundles/default")
        if path == "/version":
            body = {"gitVersion": "v1.34.0"}
        else:
            body = {"items": objects(path), "metadata": {}}
            for item in body["items"]:
                item["metadata"].update(creationTimestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), uid="new", generation=1)
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


host, port = args.proxy_address.split(":")
server = HTTPServer((host, int(port)), Handler)
print("Running HTTPs proxy service on:", args.proxy_address, flush=True)
Path(args.output_kubeconfig).write_text(json.dumps({
    "apiVersion": "v1", "kind": "Config", "current-context": "bundle", "contexts": [{"name": "bundle", "context": {"cluster": "bundle", "user": "bundle"}}],
    "clusters": [{"name": "bundle", "cluster": {"server": f"http://{args.proxy_address}/bundles/default"}}], "users": [{"name": "bundle", "user": {}}]}))
server.serve_forever()
