"""Data types and the knowledge base."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from enum import IntEnum
from functools import lru_cache
from importlib import resources

import yaml


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        return cls[value.upper()]

    def __str__(self) -> str:
        return self.name


@dataclass(frozen=True)
class Knowledge:
    id: str
    title: str
    severity: Severity
    what: str
    how: str
    causes: list
    diagnose: list
    fix: list
    verify: list
    docs: list

    @property
    def area(self) -> str:
        return self.id.split("-", 1)[0]


AREAS = {
    "CP": "Control plane",
    "NODE": "Nodes",
    "POD": "Pods",
    "WORK": "Workloads",
    "NET": "Network",
    "STOR": "Storage",
    "CFG": "Configuration",
    "CRD": "Custom resource definitions",
    "CR": "Custom resources",
    "SEC": "Security",
    "BP": "Best practice",
    "EVT": "Events",
    "FLUX": "Flux delivery",
    "CAPI": "Cluster API",
    "NKP": "NKP platform",
    "LOG": "Logs",
    "BUN": "Support bundle",
}


@lru_cache(maxsize=1)
def catalog() -> dict:
    raw = yaml.safe_load(resources.files(__package__).joinpath("knowledge.yaml").read_text("utf-8"))
    out = {}
    for check_id, entry in raw.items():
        entry = dict(entry)
        entry["severity"] = Severity.parse(entry["severity"])
        out[check_id] = Knowledge(id=check_id, **entry)
    return out


_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def clean(text) -> str:
    """Remove control characters. Text from a cluster must not be able to control the terminal."""
    return _CONTROL.sub("", str(text).replace("\t", " "))


def key(kind: str, namespace, name: str) -> str:
    return f"{kind}/{namespace or ''}/{name}"


@dataclass
class Finding:
    """One problem.

    summary   what is wrong with this object, in one sentence
    evidence  facts from the cluster that prove it
    fix       repair steps for exactly this case (the general ones come from the knowledge base)
    affected  names of the Pods or objects that have the same problem
    depends   keys of objects that can be the real cause of this finding
    log_from  (namespace, pod, container) whose log helps to explain the problem
    """

    id: str
    kind: str
    namespace: str | None
    name: str
    summary: str
    evidence: list = field(default_factory=list)
    fix: list = field(default_factory=list)
    affected: list = field(default_factory=list)
    depends: list = field(default_factory=list)
    variables: dict = field(default_factory=dict)
    severity: Severity | None = None
    log_from: tuple | None = None
    log: list = field(default_factory=list)
    group: str = ""
    caused_by: list = field(default_factory=list)
    general_fix: bool = True
    local: bool = True  # False on a platform where advice about kind (docker) makes no sense
    provides: list = field(default_factory=list)  # keys of objects that this one creates: they are missing because of it
    notes: int = 0  # so many lines at the start of `fix` are about the platform, and not about this problem
    layer: str = "apps"
    explains: int = 0  # so many other findings are a result of this one
    context: str = ""  # set when the user chose a kubectl context, so that the commands use it too

    def __post_init__(self):
        if self.severity is None:
            self.severity = self.knowledge.severity
        self.summary = clean(self.summary)
        self.evidence = [clean(e) for e in self.evidence if e]

    @property
    def knowledge(self) -> Knowledge:
        return catalog()[self.id]

    @property
    def target(self) -> str:
        prefix = f"{self.namespace}/" if self.namespace and self.kind != "Namespace" else ""
        return f"{self.kind} {prefix}{self.name}"

    @property
    def key(self) -> str:
        return key(self.kind, self.namespace, self.name)

    def keys(self) -> set:
        """All objects that this finding is about."""
        return {self.key} | set(self.affected) | set(self.provides)

    def render(self, text: str) -> str:
        """Fill in {ns}, {name}, {pod}, {container} and {node}."""
        if self.namespace is None and "ns" not in self.variables:
            text = text.replace(" -n {ns}", "")  # the object does not live in a namespace
        values = {
            "ns": self.namespace or "<namespace>",
            "name": self.name,
            "kind": self.kind.lower(),
            "pod": self.name if self.kind == "Pod" else "<pod>",
            "container": "<container>",
            "node": self.name if self.kind == "Node" else "<node>",
        }
        values.update({k: v for k, v in self.variables.items() if v})
        return self.with_context(re.sub(r"\{(ns|name|kind|pod|container|node)\}", lambda m: str(values[m.group(1)]), text))

    def with_context(self, text: str) -> str:
        if not self.context:
            return text
        return re.sub(r"(^|[`|] ?)kubectl (?!--context|config)", rf"\1kubectl --context {shlex.quote(self.context)} ", text)

    def diagnose_steps(self) -> list:
        return [self.render(s) for s in self.knowledge.diagnose]

    def fix_steps(self) -> list:
        general = [s for s in self.knowledge.fix if self.local or "With kind" not in s] if self.general_fix else []
        return [clean(s) for s in [*map(self.with_context, self.fix), *map(self.render, general)]]

    def verify_steps(self) -> list:
        if self.knowledge.area == "POD" and self.kind in ("Deployment", "StatefulSet", "DaemonSet"):
            # The repair creates new Pods with new names, so watch the workload and not the old Pod.
            return [self.with_context(f"kubectl -n {self.namespace} rollout status {self.kind.lower()}/{self.name}")]
        return [self.render(s) for s in self.knowledge.verify]

    def affected_names(self) -> list:
        names = []
        for item in self.affected:
            kind, ns, name = item.split("/", 2)
            names.append(f"{ns}/{name}" if ns and ns != self.namespace else name)
        return names

    def to_dict(self) -> dict:
        k = self.knowledge
        return {
            "id": self.id,
            "severity": str(self.severity),
            "area": AREAS[k.area],
            "title": k.title,
            "kind": self.kind,
            "namespace": self.namespace,
            "name": self.name,
            "summary": self.summary,
            "evidence": self.evidence,
            "log": self.log,
            "affected": self.affected_names(),
            "causedBy": self.caused_by,
            "layer": self.layer,
            "explains": self.explains,
            "explanation": {"what": k.what, "how": k.how, "commonCauses": k.causes},
            "diagnose": self.diagnose_steps(),
            "fix": self.fix_steps(),
            "verify": self.verify_steps(),
            "docs": k.docs,
        }
