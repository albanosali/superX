"""Starts a real Kubernetes API from a support bundle with troubleshoot-live, and stops it again.

troubleshoot-live (https://github.com/mhrabovcin/troubleshoot-live, Apache 2.0) starts kube-apiserver and etcd on this computer
and imports the objects of the bundle. So kubectl, k9s and superX can read the bundle like a cluster. No kubelet, scheduler or controller runs.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from .bundle import Bundle
from .cluster import Cluster, LiveReader

PROJECT = "https://github.com/mhrabovcin/troubleshoot-live"
# The API cannot hold these, or troubleshoot-live has values of its own server for them.
FROM_BUNDLE = {"configmaps", "secrets", "apiservices", "leases"}  # leases: their times decide about CP-LEASE


class LiveProblem(ValueError):
    pass


def find_program(given=None) -> str | None:
    program = given or os.environ.get("TROUBLESHOOT_LIVE") or shutil.which("troubleshoot-live")
    if given and not (shutil.which(given) or os.access(given, os.X_OK)):
        raise LiveProblem(f"{given} is not a program that can be started")
    return program


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class LiveServer:
    """One troubleshoot-live process for one bundle."""

    def __init__(self, bundle: Bundle, program: str, folder: Path, name: str, workers=None):
        self.bundle, self.program = bundle, program
        self.folder = Path(tempfile.mkdtemp(prefix="superx-live-"))
        self.kubeconfig = folder / f"{name}.kubeconfig"
        self.port, self.process, self.workers = free_port(), None, workers
        self.output, self.state, self.error = [], "waiting", ""
        self.started = self.ready = 0.0

    def start(self, timeout=900, progress=lambda text: None) -> None:
        """Returns when the API answers. The import of a large bundle takes some minutes."""
        self.state, self.started = "starting", time.time()
        copy = self.bundle.repaired_copy(self.folder)
        self.kubeconfig.parent.mkdir(parents=True, exist_ok=True)
        self.kubeconfig.unlink(missing_ok=True)
        command = [self.program, "serve", str(copy), "--proxy-address", f"127.0.0.1:{self.port}", "--output-kubeconfig", str(self.kubeconfig)]
        if self.workers:
            command += ["--import-workers", str(self.workers)]
        try:
            self.process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, cwd=self.folder, text=True, errors="replace",
                                            **({"start_new_session": True, "preexec_fn": _more_files} if os.name == "posix" else {}))
        except OSError as problem:
            self._fail(f"cannot start {self.program}: {problem}")
        threading.Thread(target=self._listen, daemon=True).start()
        while time.time() - self.started < timeout:
            if self.process.poll() is not None:
                time.sleep(0.2)
                self._fail(f"troubleshoot-live has stopped with code {self.process.returncode}: {self.last_words()}")
            if self.kubeconfig.exists() and self._answers():
                self.state, self.ready = "ready", time.time()
                os.chmod(self.kubeconfig, 0o600)
                return
            progress(f"troubleshoot-live imports the bundle ({time.time() - self.started:.0f}s)")
            time.sleep(0.5)
        self._fail(f"troubleshoot-live was not ready after {timeout} seconds")

    def _fail(self, text):
        self.state, self.error = "failed", text
        self.stop()
        raise LiveProblem(text)

    def _listen(self):
        for line in self.process.stdout:
            self.output.append(re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", line.rstrip()))
            del self.output[:-400]

    def last_words(self) -> str:
        lines = [x for x in self.output if x.strip()]
        return " / ".join(lines[-4:])[-600:] or "no message"

    def _answers(self) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=1):
                return True
        except OSError:
            return False

    def stop(self) -> None:
        process = self.process
        if process and process.poll() is None:
            if os.name == "posix":
                process.send_signal(signal.SIGINT)  # it then stops kube-apiserver and etcd by itself
            else:
                process.terminate()
            try:
                process.wait(25)
            except subprocess.TimeoutExpired:
                if os.name == "posix":
                    os.killpg(process.pid, signal.SIGKILL)
                else:
                    process.kill()
        if self.state == "ready":
            self.state = "stopped"
        self.kubeconfig.unlink(missing_ok=True)
        shutil.rmtree(self.folder, ignore_errors=True)

    # -- diagnosis ------------------------------------------------------------
    def read(self, direct: Cluster, progress=lambda text: None) -> Cluster:
        """The cluster as the API shows it. What the API cannot have (logs, node files, the time of the bundle) comes from the bundle."""
        cluster = LiveReader(str(self.kubeconfig)).collect([], progress)
        # This API server is new, so it has objects of its own, and its health says nothing about the real cluster.
        lost = {}
        for name in list(cluster.data):
            if name in FROM_BUNDLE or name not in direct.data:
                cluster.data.pop(name)
                continue
            wanted = {_name(o) for o in direct.list(name)}
            objects = [o for o in cluster.data[name] if _name(o) in wanted]
            have = {_name(o) for o in objects}
            rest = [o for o in direct.list(name) if _name(o) not in have]
            if rest:
                lost[name] = len(rest)
            cluster.data[name] = objects + rest
        for name, objects in direct.data.items():
            cluster.data.setdefault(name, objects)
        cluster.errors = dict(direct.errors)
        real = {_name(o, k): o for k, v in direct.data.items() for o in v}
        for name, objects in cluster.data.items():
            for obj in objects:  # the import gives new times, ids and generations, and it cannot import a deletionTimestamp
                saved = real.get(_name(obj, name))
                if saved:
                    obj["metadata"] = saved["metadata"]
                    if obj.get("status") != saved.get("status"):  # some parts of a status, such as an approval, cannot be imported
                        obj.pop("status", None)
                        if "status" in saved:
                            obj["status"] = saved["status"]
                    obj.pop("_specChanged", None)
                    if "_specChanged" in saved:
                        obj["_specChanged"] = saved["_specChanged"]
        for name in ("readyz", "readyzStatus", "certificateExpiry"):
            cluster.meta.pop(name, None)
        cluster.meta.update({k: v for k, v in direct.meta.items() if k in ("context", "version", "collectedAt", "bundle", "bundleProblems", "customResourceErrors")})
        cluster.meta.update(server="troubleshoot-live", notImported=lost)
        cluster._reader, cluster.bundle = direct._reader, direct.bundle
        return cluster


def _name(obj, resource=None):
    meta = obj["metadata"]
    return (resource, obj.get("_crd"), meta.get("namespace"), meta["name"])


def _more_files():
    """etcd and kube-apiserver need many open files. The default limit of macOS and some Linux systems is too small."""
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = 65536 if hard == resource.RLIM_INFINITY else min(65536, hard)
    if soft != resource.RLIM_INFINITY and soft < wanted:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
        except (ValueError, OSError):
            pass
