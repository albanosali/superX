"""Reads a support bundle: the archive that `nkp diagnose` (or `dkp diagnose`, or troubleshoot.sh) writes.

A bundle is a folder with one JSON or YAML file for each type and namespace, the logs of the Pods, and files from the nodes.
Nothing in it is trusted: it comes from another machine, so names are checked and links are not followed.
"""

from __future__ import annotations

import atexit
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath

import yaml

from .cluster import RESOURCES, Cluster, _slim, _slim_crd, _slim_custom, parse_time, redact

# file or folder below cluster-resources -> name in superX
FILES = {
    "nodes": "nodes", "namespaces": "namespaces", "pods": "pods", "services": "services", "events": "events", "configmaps": "configmaps",
    "serviceaccounts": "serviceaccounts", "pvcs": "persistentvolumeclaims", "pvs": "persistentvolumes", "resource-quota": "resourcequotas",
    "endpointslices": "endpointslices", "deployments": "deployments", "replicasets": "replicasets", "statefulsets": "statefulsets",
    "daemonsets": "daemonsets", "jobs": "jobs", "cronjobs": "cronjobs", "pod-disruption-budgets": "poddisruptionbudgets", "ingress": "ingresses",
    "ingress-classes": "ingressclasses", "network-policy": "networkpolicies", "storage-classes": "storageclasses", "volumeattachments": "volumeattachments",
    "leases": "leases", "validating-webhook-configurations": "validatingwebhookconfigurations", "mutating-webhook-configurations": "mutatingwebhookconfigurations",
    "certificatesigningrequests": "certificatesigningrequests", "clusterrolebindings": "clusterrolebindings", "rolebindings": "rolebindings", "roles": "roles",
    "clusterroles": "clusterroles", "limitranges": "limitranges", "priorityclasses": "priorityclasses",
}
ENDINGS = (".tar.gz", ".tgz", ".tar")
LIMIT_BYTES, LIMIT_FILES = 40 * 2**30, 1_000_000  # an archive that is larger is a mistake or an attack
HIDDEN = "***HIDDEN***"


class LOADER(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
    """Times stay text, as they are in JSON."""


LOADER.yaml_implicit_resolvers = {k: [r for r in v if r[0] != "tag:yaml.org,2002:timestamp"] for k, v in LOADER.yaml_implicit_resolvers.items()}
READ_MAX = 64 * 2**20  # of one log; of a larger one superX reads the end
_STAMP = re.compile(r"(\d{4})-(\d\d)-(\d\d)[T_-](\d\d)[_:-](\d\d)[_:-](\d\d)")


class BundleProblem(ValueError):
    pass


def is_bundle(path) -> bool:
    return os.path.isdir(path) or str(path).lower().endswith(ENDINGS)


# ------------------------------------------------------------------ unpack
def _safe(name: str):
    parts = [p for p in PurePosixPath(name.replace("\\", "/")).parts if p not in ("", ".", "/")]
    if not parts or ".." in parts or any(":" in p and os.name == "nt" or "\x00" in p for p in parts):
        return None
    return Path(*parts)


def unpack(path: str, progress=lambda text: None) -> Path:
    """Write the regular files of the archive to a private folder. The folder is deleted when superX ends."""
    target = Path(tempfile.mkdtemp(prefix="superx-bundle-"))
    atexit.register(shutil.rmtree, target, ignore_errors=True)
    size = count = 0
    links = []
    try:
        with tarfile.open(path, "r:*") as archive:
            for member in archive:
                name = _safe(member.name)
                if name is None or not (member.isreg() or member.issym() or member.islnk()):
                    continue
                if not member.isreg():
                    links.append((name, member))
                    continue
                size, count = size + member.size, count + 1
                if size > LIMIT_BYTES or count > LIMIT_FILES:
                    raise BundleProblem(f"{path} is too large to be a support bundle")
                if count % 500 == 0:
                    progress(f"unpacking {count} files")
                file = target / name
                file.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(member) as source, open(file, "wb") as out:
                    shutil.copyfileobj(source, out, 1 << 20)
                os.utime(file, (member.mtime, member.mtime))
    except (tarfile.TarError, EOFError, OSError) as problem:
        if count and isinstance(problem, (EOFError, tarfile.ReadError)):
            (target / ".superx-cut").write_text("The archive ends too early. It was probably not copied completely.")
        else:
            shutil.rmtree(target, ignore_errors=True)
            raise BundleProblem(f"cannot open {path}: {problem}") from problem
    for name, member in links:  # the collector links the same log under two names: copy it if the goal is inside the bundle
        base = PurePosixPath(member.name).parent if member.issym() else PurePosixPath()
        goal = _safe(os.path.normpath(str(base / member.linkname)))
        if goal and (target / goal).is_file() and not (target / name).exists():
            (target / name).parent.mkdir(parents=True, exist_ok=True)
            os.link(target / goal, target / name)
    return target


def find_root(folder: Path) -> Path:
    """The folder that contains cluster-resources."""
    if (folder / "cluster-resources").is_dir():
        return folder
    for found in sorted(folder.glob("*/cluster-resources")) + sorted(folder.glob("*/*/cluster-resources")):
        if found.is_dir():
            return found.parent
    raise BundleProblem(f"{folder.name if not folder.name.startswith('superx-bundle-') else 'the archive'} has no folder cluster-resources, so it is not a support bundle of `nkp diagnose`")


# ------------------------------------------------------------------ parse
def parse(path: Path):
    text = path.read_text("utf-8", "replace")
    if path.suffix == ".json":
        try:
            return json.loads(text)
        except ValueError:
            return yaml.load(text, LOADER)  # a hidden value can break the JSON, and YAML is less strict
    return yaml.load(text, LOADER)


def items_of(content) -> list:
    """The formats of the collector versions: a List object, or a plain array."""
    if isinstance(content, dict):
        content = content.get("items") if "items" in content else [content] if "metadata" in content else []
    return [o for o in content or [] if isinstance(o, dict) and isinstance(o.get("metadata"), dict) and o["metadata"].get("name")]


def slices_from(endpoints) -> list:
    """Older bundles have only Endpoints. The checks read EndpointSlices."""
    out = []
    for item in endpoints:
        meta = item["metadata"]
        for number, subset in enumerate(item.get("subsets") or []):
            out.append({"metadata": {"name": f"{meta['name']}-{number}", "namespace": meta.get("namespace"), "creationTimestamp": meta.get("creationTimestamp"),
                                     "labels": {**(meta.get("labels") or {}), "kubernetes.io/service-name": meta["name"]}},
                        "addressType": "IPv4", "ports": subset.get("ports") or [],
                        "endpoints": [{"addresses": [a["ip"]], "conditions": {"ready": ready}, "nodeName": a.get("nodeName"), "targetRef": a.get("targetRef")}
                                      for ready, name in ((True, "addresses"), (False, "notReadyAddresses")) for a in subset.get(name) or [] if a.get("ip")]})
    return out


class Bundle:
    """One support bundle on disk."""

    def __init__(self, path: str, progress=lambda text: None):
        self.path = str(path)
        if not os.path.exists(path):
            raise BundleProblem(f"{path} does not exist")
        if not is_bundle(path):
            raise BundleProblem(f"{path} is not a folder and does not end with {', '.join(ENDINGS)}")
        self.temporary = not os.path.isdir(path)
        folder = unpack(path, progress) if self.temporary else Path(path).resolve()
        self.cut = (folder / ".superx-cut").exists()
        self.root = find_root(folder)
        self.resources = self.root / "cluster-resources"
        self.name = re.sub(r"(\.tar\.gz|\.tgz|\.tar)$", "", Path(path).resolve().name, flags=re.I)
        self.problems = []      # what the collector could not read, and files that are damaged
        self._logs = None
        self._nodes = None

    # -- files ----------------------------------------------------------------
    def files(self, folder: Path):
        """Regular files below a folder, never through a link that leaves the bundle."""
        for base, _, names in os.walk(folder):
            for name in sorted(names):
                file = Path(base) / name
                try:
                    if stat.S_ISREG(file.lstat().st_mode) or self.root.resolve() in file.resolve().parents:
                        yield file
                except OSError:
                    continue

    def _load(self, name: str):
        """All objects of one type, or None if the bundle does not have them."""
        single, folder, found, out = None, self.resources / name, {}, []
        if _safe(name) != Path(name):  # the name of a CRD comes from the bundle
            return None
        for ending in (".json", ".yaml", ".yml"):
            if (self.resources / (name + ending)).is_file():
                single = self.resources / (name + ending)
                break
        if single:
            found[""] = single
        elif folder.is_dir():
            for file in self.files(folder):
                if file.suffix in (".json", ".yaml", ".yml") and file.parent == folder and not file.stem.endswith("-errors"):
                    if file.suffix == ".json" or file.stem not in found:
                        found[file.stem] = file
        if not found and not folder.is_dir():
            return None
        for file in found.values():
            if self.root.resolve() not in file.resolve().parents:
                continue  # a link that leaves the bundle
            try:
                out += items_of(parse(file))
            except (ValueError, yaml.YAMLError, RecursionError) as problem:
                self.problems.append((self.short(file), f"damaged file: {type(problem).__name__}"))
        return out

    def short(self, file: Path) -> str:
        return file.relative_to(self.root).as_posix()

    def text(self, name: str, tail=READ_MAX) -> str:
        """The end of one file of the bundle. `name` can come from the browser."""
        safe = _safe(name)
        file = (self.root / safe).resolve() if safe else None
        if not file or self.root.resolve() not in file.parents or not file.is_file():
            raise FileNotFoundError(name)
        with open(file, "rb") as handle:
            handle.seek(max(0, file.stat().st_size - tail))
            return handle.read().decode("utf-8", "replace")

    # -- logs -----------------------------------------------------------------
    @property
    def logs(self) -> dict:
        """(namespace, pod, container, previous) -> file. The folder names differ between the collectors, so use the known Pods."""
        if self._logs is None:
            tails = {}
            for file in self.files(self.root):
                if file.suffix == ".log":
                    parts = file.relative_to(self.root).with_suffix("").parts
                    for n in (2, 3):
                        if len(parts) > n - (parts[0] != "cluster-resources"):
                            tails.setdefault("/".join(parts[-n:]), file)
            self._logs = {}
            for pod in self._pods:
                ns, name = pod["metadata"].get("namespace"), pod["metadata"]["name"]
                spec = pod.get("spec") or {}
                for box in [x["name"] for g in ("initContainers", "containers", "ephemeralContainers") for x in spec.get(g) or []]:
                    for previous, ending in ((False, ""), (True, "-previous")):
                        # allLogs: <ns>/<pod>-<container>.log   clusterResources: <ns>/<pod>/<container>.log   logs: <pod>/<container>.log
                        file = next((tails[t] for t in (f"{ns}/{name}-{box}{ending}", f"{ns}/{name}/{box}{ending}", f"{name}/{box}{ending}") if t in tails), None)
                        if file:
                            self._logs[(ns, name, box, previous)] = file
        return self._logs

    def read_log(self, namespace, pod, container, lines, order=(True, False)) -> tuple:
        for previous in order:
            file = self.logs.get((namespace, pod, container, previous))
            if file:
                text = self.text(self.short(file), max(65536, lines * 400)).rstrip()
                if text:
                    return "\n".join(text.splitlines()[-lines:]), ""
        return "", "the bundle has no log of this container"

    # -- node files -----------------------------------------------------------
    @property
    def node_files(self) -> dict:
        """node -> {name: file}: <collector>/<node>/data/<file>, written by the node collector of NKP."""
        if self._nodes is None:
            self._nodes = {}
            for folder in sorted(self.root.iterdir()):
                if folder.name in ("cluster-resources", "cluster-info", "configmaps", "secrets", "pod-logs", "allPodLogs") or not folder.is_dir():
                    continue
                for node in sorted(p for p in folder.iterdir() if p.is_dir() and p.name in self._node_names):
                    for file in self.files(node):
                        self._nodes.setdefault(node.name, {})[file.relative_to(node).as_posix().removeprefix("data/")] = file
        return self._nodes

    # -- the cluster ----------------------------------------------------------
    def _collected(self, data) -> datetime:
        """When was the bundle made? The leases are renewed every few seconds, so the newest one tells the time of the cluster."""
        beats = [t for t in (safe_time((x.get("spec") or {}).get("renewTime")) for x in data.get("leases") or []) if t]
        node = next((f for f in (self.resources / "nodes.json", self.resources / "nodes.yaml") if f.is_file()), None)
        written = datetime.fromtimestamp(node.stat().st_mtime, timezone.utc) if node and self.temporary and node.stat().st_mtime > 0 else None
        if not beats:
            beats = [t for e in data.get("events") or [] for t in (safe_time(e.get("lastTimestamp")), safe_time(e["metadata"].get("creationTimestamp"))) if t]
        beats.sort()
        if beats:
            # A node with a wrong clock can write a time far in the future. Do not let one lease decide.
            newest = next((t for t in reversed(beats) if sum(abs((t - o).total_seconds()) < 120 for o in beats) * 2 > min(3, len(beats))), beats[-1])
            if not written or abs((newest - written).total_seconds()) < 7200:
                return newest
        if written:
            return written
        match = _STAMP.search(self.root.name) or _STAMP.search(self.name)
        return datetime(*map(int, match.groups()), tzinfo=timezone.utc) if match else datetime.now(timezone.utc)

    def _errors(self):
        """`*-errors.json` tells what the collector was not allowed or not able to read."""
        for file in self.files(self.root):
            if file.name.endswith(("-errors.json", "-error.json")) or file.name == "errors.json":
                try:
                    content = parse(file)
                except (ValueError, yaml.YAMLError):
                    continue
                entries = content.items() if isinstance(content, dict) else enumerate(content) if isinstance(content, list) else []
                for name, text in entries:
                    if text:
                        self.problems.append((self.short(file) + (f" ({name})" if isinstance(name, str) else ""), redact(str(text))[:300]))

    def read(self, progress=lambda text: None) -> Cluster:
        self.problems = []
        data, errors, raw = {}, {}, {}
        for source, name in FILES.items():
            progress(name)
            found = self._load(source)
            if found is None:
                continue
            raw[name] = found
        if not raw.get("nodes") and not raw.get("pods") and not raw.get("namespaces"):
            raise BundleProblem(f"{self.path} has no nodes, Pods and namespaces, so the collector could not read the cluster. Look at the *-errors.json files in it")
        if "endpointslices" not in raw:
            old = self._load("endpoints")
            if old is not None:
                raw["endpointslices"] = slices_from(old)
        self._pods = raw.get("pods") or []
        self._node_names = {n["metadata"]["name"] for n in raw.get("nodes") or []}
        for name, objects in raw.items():
            if name == "configmaps":  # the values stay in the file
                objects = [{"metadata": {k: v for k, v in o["metadata"].items() if k != "managedFields"}} for o in objects]
            data[name] = [_slim(o) for o in objects]
        for name, entry in RESOURCES.items():
            if name not in data and not entry[3]:
                errors[name] = "not in this bundle"
        # The collector takes only chosen Secrets, so a Secret that is not here can still exist in the cluster.
        errors["secrets"] = "a bundle has only some of the Secrets"
        meta = {"context": self.name, "server": "support bundle", "namespaces": [], "selected": [], "bundle": self.path}
        meta.update(self._custom(data, errors, progress))
        try:
            version = parse(self.root / "cluster-info" / "cluster_version.json")
            meta["version"] = version.get("string") or (version.get("info") or {}).get("gitVersion") or ""
        except (OSError, ValueError, AttributeError, yaml.YAMLError):
            meta["version"] = max(((n["status"].get("nodeInfo") or {}).get("kubeletVersion", "") for n in data.get("nodes", []) if n.get("status")), default="")
        meta["collectedAt"] = self._collected(data).isoformat()
        self._errors()
        if self.cut:
            self.problems.insert(0, (Path(self.path).name, "The archive ends too early. It was probably not copied completely, so objects can be missing."))
        meta["bundleProblems"] = [list(p) for p in self.problems]
        cluster = Cluster(data, errors, meta)
        cluster._reader = self.read_log
        cluster.bundle = self
        return cluster

    def _custom(self, data, errors, progress) -> dict:
        crds = self._load("custom-resource-definitions")
        if crds is None:
            errors["customresourcedefinitions"] = "not in this bundle"
            return {}
        # superX needs the schema of no CRD, but a damaged one must not stop the rest
        crds = [_slim_crd(c) for c in crds if (c.get("spec") or {}).get("names") and c["spec"].get("versions")]
        folder, objects, failures, versions = self.resources / "custom-resources", [], {}, {}
        for number, crd in enumerate(crds, 1):
            name = crd["metadata"]["name"]
            progress(f"custom resources {number}/{len(crds)} {name}")
            found = self._load(f"custom-resources/{name}") or []
            objects += [_slim_custom(o, crd) for o in found]
            if name.endswith(".gateway.networking.k8s.io") and name.split(".")[0] in ("gateways", "httproutes", "gatewayclasses"):
                data[name.split(".")[0]] = [_slim(o) for o in found]
            versions[name] = str(found[0].get("apiVersion", "")).split("/")[-1] if found else next((v["name"] for v in crd["spec"]["versions"] if v.get("storage")), "")
        try:
            for name, text in (parse(folder / "custom-resources-errors.json") or {}).items():
                failures[name.split("/")[0]] = f"the collector could not read it: {redact(str(text))[:160]}"
        except (OSError, ValueError, AttributeError, yaml.YAMLError):
            pass
        data["customresourcedefinitions"], data["customresources"] = crds, objects
        return {"customResourceErrors": failures, "customResourceVersions": versions}

    # -- for troubleshoot-live --------------------------------------------------
    def repaired_copy(self, target: Path) -> Path:
        """A copy without `***HIDDEN***`. The Kubernetes API refuses an object that has it in the place of an IP address or a name."""
        target = target / re.sub(r"[^\w.-]", "_", self.root.name)
        for folder in ("cluster-info", "cluster-resources", "configmaps"):
            for file in self.files(self.root / folder) if (self.root / folder).is_dir() else []:
                out = target / self.short(file)
                out.parent.mkdir(parents=True, exist_ok=True)
                if file.suffix == ".log":  # superX serves the logs itself, but kubectl wants them too
                    shutil.copyfile(file, out)
                else:
                    out.write_text(repair(file.read_text("utf-8", "replace")), "utf-8")
        (target / "secrets").mkdir(parents=True, exist_ok=True)
        (target / "configmaps").mkdir(parents=True, exist_ok=True)
        for (ns, pod, box, previous), file in self.logs.items():
            out = target / "pod-logs" / str(ns) / f"{pod}-{box}{'-previous' if previous else ''}.log"
            if _safe(f"{ns}/{pod}-{box}"):
                out.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(file, out)
        return target


def repair(text: str) -> str:
    """`***HIDDEN***.49.39` becomes 198.18.49.39 (a range that is reserved for tests), every other mark becomes `redacted`."""
    if HIDDEN not in text:
        return text
    text = re.sub(re.escape(HIDDEN) + r"((?:\.\d{1,3}){1,3})(?![\d.])", lambda m: ".".join(["198", "18", "0"][:4 - m.group(1).count(".")]) + m.group(1), text)
    return text.replace(HIDDEN, "redacted")


def safe_time(value):
    when = parse_time(value)
    return when if when and when < datetime.now(timezone.utc) + timedelta(days=3650) else None
