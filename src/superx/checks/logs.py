"""Searches all logs of a support bundle for lines that name a known problem.

Only words that have one clear meaning are used. "error" alone says nothing, because healthy programs write it too.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..cluster import parse_time, redact
from ..models import Finding, Severity, key
from ..util import duration, short, workload_of
from . import check

TAIL = 6 * 2**20    # bytes from the end of each log
DAY, HOUR = 86400, 3600


@dataclass(frozen=True)
class Rule:
    id: str
    words: tuple                # one of these must be in the text (lower case, a fast first test)
    pattern: str
    where: str = ""             # only Pods and files whose path fits
    least: int = 1              # so many lines at least
    regex: object = field(init=False, compare=False, default=None)
    place: object = field(init=False, compare=False, default=None)

    def __post_init__(self):
        object.__setattr__(self, "regex", re.compile(self.pattern, re.I))
        object.__setattr__(self, "place", re.compile(self.where, re.I))


RULES = [
    Rule("LOG-PRISM-LOGIN", ("prism", "nutanix", "status: 40", "invalid credentials", "unauthorized"),
         r"(prism|nutanix|9440|client error).{0,300}(\b40[13]\b|unauthori[sz]ed|invalid.{0,20}credentials|access denied)|invalid nutanix credentials", r"capx|nutanix|ntnx|caren|cluster-api-runtime"),
    Rule("LOG-ETCD-SPACE", ("space exceeded", "nospace"), r"database space exceeded|alarm:\s*NOSPACE"),
    Rule("LOG-ETCD-SLOW", ("took too long", "slow fdatasync", "lost leader", "overloaded"),
         r"apply request took too long|slow fdatasync|lost leader|leader is overloaded|failed to send out heartbeat on time", r"etcd", 20),
    Rule("LOG-CLOCK", ("not yet valid", "clock drift", "clock difference", "clock skew"),
         r"not yet valid: current time \S+ is before|clock (drift|difference|skew).{0,80}(high|too)|high clock drift"),
    Rule("LOG-CERT-EXPIRED", ("certificate has expired",), r"certificate has expired(?! or is not yet valid: current time \S+ is before)"),
    Rule("LOG-DISK-FULL", ("no space left",), r"no space left on device"),
    Rule("LOG-DNS", ("no such host", "misbehaving", ":53: "), r"lookup \S+.{0,60}(no such host|server misbehaving|i/o timeout)", least=5),
    Rule("LOG-NO-ROUTE", ("no route to host", "network is unreachable"), r"no route to host|network is unreachable", least=5),
    Rule("LOG-REGISTRY-LIMIT", ("toomanyrequests",), r"toomanyrequests"),
    Rule("LOG-LEADER-LOST", ("leader election lost", "failed to renew lease", "leaderelection lost"), r"leader ?election lost|failed to renew lease", least=3),
    Rule("LOG-PANIC", ("panic: ",), r"^(\S+ )?panic: "),
    Rule("LOG-NODE-OOM", ("out of memory: kill", "oom-kill"), r"out of memory: kill(ed)? process|oom-kill:", r"^node:"),
    Rule("LOG-NODE-RUNTIME", ("pleg is not healthy", "runtime is down", "runtime not ready"), r"pleg is not healthy|container runtime (is down|not ready)|runtime ?not ?ready", r"^node:", 3),
]

_RFC = re.compile(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d(?:\.\d+)?)\s?(Z|[+-]\d\d:?\d\d)?")
_KLOG = re.compile(r"\b[IWEF](\d\d)(\d\d) (\d\d:\d\d:\d\d)")


def line_time(line: str, now: datetime):
    """The time of a log line. The formats differ, and some programs write none."""
    head = line[:200]
    match = _RFC.search(head)
    if match:
        zone = match.group(3) or "Z"
        return parse_time(f"{match.group(1)}T{match.group(2)}{zone if zone == 'Z' or ':' in zone else zone[:3] + ':' + zone[3:]}")
    match = _KLOG.search(head)
    if match:
        try:
            when = datetime(now.year, int(match.group(1)), int(match.group(2)), *map(int, match.group(3).split(":")), tzinfo=timezone.utc)
        except ValueError:
            return None
        return when if (when - now).days < 2 else when.replace(year=now.year - 1)
    return None


def sources(c):
    """(text name, object key, workload, file name) of every log and of every text file from a node"""
    bundle = getattr(c, "bundle", None)
    if not bundle:
        return
    pods = {(p["metadata"].get("namespace"), p["metadata"]["name"]): p for p in c.list("pods")}
    for (ns, pod, box, previous), file in bundle.logs.items():
        owner = workload_of(c, pods[(ns, pod)]) if (ns, pod) in pods else ("Pod", pod)
        yield f"{ns}/{pod}/{box}{' before the last restart' if previous else ''}", key("Pod", ns, pod), f"{owner[0]} {ns}/{owner[1]}", bundle.short(file)
    for node, files in bundle.node_files.items():
        for name, file in files.items():
            if file.suffix not in (".gz", ".tar", ".zip", ".json"):
                yield f"node:{node}/{name}", key("Node", None, node), f"Node {node}", bundle.short(file)


def search(c) -> dict:
    """rule id -> [hits], one hit for each file"""
    if "_log_hits" in c.__dict__:
        return c.__dict__["_log_hits"]
    found = {}
    for name, obj, owner, file in sources(c):
        rules = [r for r in RULES if r.place.search(name)]
        try:
            text = c.bundle.text(file, TAIL)
        except OSError:
            continue
        low = text.lower()
        for rule in rules:
            if not any(w in low for w in rule.words):
                continue
            count, last, sample = 0, None, ""
            for line in text.splitlines():
                if len(line) < 20000 and rule.regex.search(line):
                    when = line_time(line, c.now)
                    if when and (c.now - when).total_seconds() > DAY:
                        continue
                    count, sample = count + 1, line
                    last = max(filter(None, (last, when)), default=None)
            if count:
                found.setdefault(rule.id, []).append({"name": name.removeprefix("node:"), "object": obj, "owner": owner, "file": file, "count": count, "last": last, "sample": redact(sample.strip())[:600]})
    c.__dict__["_log_hits"] = found
    return found


@check(*[r.id for r in RULES])
def known_lines(c):
    hits = search(c)
    for rule in RULES:
        found = sorted(hits.get(rule.id, []), key=lambda h: -h["count"])
        total = sum(h["count"] for h in found)
        if total < rule.least:
            continue
        times = [h["last"] for h in found if h["last"]]
        quiet = (c.now - max(times)).total_seconds() if times else 0
        owners = list(dict.fromkeys(h["owner"] for h in found))
        kind, _, rest = owners[0].partition(" ")  # the program with the most lines
        ns, _, name = rest.rpartition("/")
        yield Finding(rule.id, kind, ns or None, name, f"{total} {'line' if total == 1 else 'lines'} in its log" + (f" and in the logs of {short(owners[1:], 2)}" if len(owners) > 1 else "") + (f", the last one {duration(quiet)} before the bundle was made." if times else "."),
                      evidence=[f"{h['name']}: {h['count']} lines, for example: {h['sample']}" for h in found[:4]] + ([f"and {len(found) - 4} more logs"] if len(found) > 4 else []),
                      affected=list(dict.fromkeys(h["object"] for h in found)),
                      severity=Severity.LOW if quiet > 2 * HOUR else None,
                      provides=[key("Logs", None, rule.id)])


# ------------------------------------------------------------------ files from the nodes
_CERT = re.compile(r"^!?\s*(?:MISSING! )?([\w.-]+)\s+([A-Z][a-z]{2} \d{1,2}, \d{4} \d\d:\d\d) UTC\s+(\S+)", re.M)
_FULL = re.compile(r"^(\S+)\s+\S+\s+\S+\s+\S+\s+(9[5-9]|100)%\s+(/\S*)", re.M)


@check("NODE-CERT-EXPIRY", "NODE-DISK-FULL")
def node_files(c):
    bundle = getattr(c, "bundle", None)
    for node, files in (bundle.node_files if bundle else {}).items():
        soon, full = [], []
        for name, file in files.items():
            if not re.search(r"cert|df|disk|storage", name, re.I) or file.stat().st_size > 2**20:
                continue
            text = bundle.text(bundle.short(file))
            for match in _CERT.finditer(text):  # the table of `kubeadm certs check-expiration`
                days = (datetime.strptime(match.group(2), "%b %d, %Y %H:%M").replace(tzinfo=timezone.utc) - c.now).days
                if days < 30:
                    soon.append((days, match.group(1)))
            for match in _FULL.finditer(text):  # the table of `df`
                if not re.search(r"/snap/|squashfs|/run/containerd|overlay|iso9660|^/dev/(loop|sr)", match.group(0)):
                    full.append(f"{match.group(3)} ({match.group(1)}) is {match.group(2)}% full")
        if soon:
            soon.sort()
            yield Finding("NODE-CERT-EXPIRY", "Node", None, node, f"The certificate {soon[0][1]} " + (f"is valid for {soon[0][0]} more days." if soon[0][0] >= 0 else "has expired."),
                          evidence=[f"{n}: {d} days left" if d >= 0 else f"{n}: expired {-d} days ago" for d, n in soon], severity=Severity.CRITICAL if soon[0][0] < 7 else None)
        if full:
            yield Finding("NODE-DISK-FULL", "Node", None, node, "A disk of this node is almost full.", evidence=sorted(set(full))[:8])


@check("BUN-INCOMPLETE")
def incomplete(c):
    """What the bundle does not have. A missing file must not look like good health."""
    problems = c.meta.get("bundleProblems") or []
    bundle = getattr(c, "bundle", None)
    seen = bundle.node_files if bundle else {}
    blind = [n["metadata"]["name"] for n in c.list("nodes") if n["metadata"]["name"] not in seen] if seen else []
    blind += [n for n, files in seen.items() if any("copy-error" in f for f in files)]
    if not problems and not blind:
        return
    yield Finding("BUN-INCOMPLETE", "Bundle", None, c.meta.get("context", "bundle"), "The collector could not read everything" + (f". It has no files from {len(blind)} nodes." if blind else "."),
                  evidence=([f"no files from: {short(blind, 8)}. A node that cannot run the collector Pod often has a problem of its own."] if blind else []) + [f"{name}: {text}" for name, text in problems[:12]]
                  + ([f"and {len(problems) - 12} more"] if len(problems) > 12 else []), severity=Severity.MEDIUM if any("too early" in t for _, t in problems) else None)
