"""`superx validate` tests superX itself on a cluster, and `superx path` prints one traffic path."""

from __future__ import annotations

import time

from .checks import CHECKS
from .engine import scan
from .models import clean
from .paths import FOCUS, Paths
from .views import View


def validate(cluster, seconds: float) -> dict:
    """Runs every part of superX on this cluster. FAIL = superX has a defect here, WARN = something was not readable."""
    rows = []

    def add(state, name, text, details=()):
        rows.append({"state": state, "name": name, "text": text, "details": [clean(x) for x in details]})
    meta = cluster.meta
    add("PASS", "Connection", f"Kubernetes {meta.get('version') or 'with a hidden version'}, {sum(map(len, cluster.data.values()))} objects read in {seconds:.1f}s")
    started = time.time()
    report = scan(cluster)
    platform = report.platform
    add("PASS", "Platform", platform.name + (", the provider runs the control plane" if platform.managed else ""), platform.signs)
    for part, found in platform.parts.items():
        add("PASS" if found != ["not recognised"] else "WARN", part, ", ".join(found))
    add("WARN" if report.unreadable else "PASS", "Built-in types", f"{len(cluster.data)} readable, {len(report.unreadable)} not readable", [f"{k}: {v}" for k, v in report.unreadable.items()])
    failed = meta.get("customResourceErrors") or {}
    crds = cluster.list("customresourcedefinitions")
    add("WARN" if failed else "PASS", "CRDs", f"{len(crds)} found, {len(cluster.list('customresources'))} objects read", [f"{k}: {v}" for k, v in failed.items()])
    if report.broken:
        add("FAIL", "Checks", f"{len(report.broken)} of {len(CHECKS)} checks stopped with an error", [f"{k}: {v}" for k, v in report.broken.items()])
    else:
        add("PASS", "Checks", f"all {len(CHECKS)} groups of checks ran, {len(report.findings)} findings in {time.time() - started:.1f}s", [f"{k} was skipped ({v})" for k, v in report.skipped.items()])
    errors, view = [], None
    try:
        view = View(cluster, report)
        for group in view.menus():
            for menu in group["items"]:
                view.table(menu["id"])
        for ref in view.refs:
            try:
                view.detail(ref)
            except Exception as problem:  # the purpose of this command is to find such errors
                errors.append(f"{ref}: {type(problem).__name__}: {problem}")
    except Exception as problem:
        errors.append(f"{type(problem).__name__}: {problem}")
    add("FAIL" if errors else "PASS", "Dashboard pages", f"{len(errors)} errors" if errors else f"{len(view.refs)} pages can be opened", errors[:10])
    try:
        paths = view.paths.overview()
        add("PASS", "Traffic paths", f"{len(paths)} paths, {sum(p['state'] == 'ok' for p in paths)} open, {sum(p['state'] == 'warn' for p in paths)} with a weak point, "
            f"{sum(p['state'] == 'bad' for p in paths)} closed")
    except Exception as problem:
        add("FAIL", "Traffic paths", f"{type(problem).__name__}: {problem}")
    return {"ok": all(r["state"] != "FAIL" for r in rows), "platform": platform.id, "platformName": platform.name, "parts": platform.parts, "version": meta.get("version"),
            "findings": {str(k): v for k, v in report.by_severity().items()}, "rows": rows}


def validate_text(result) -> str:
    out = []
    for row in result["rows"]:
        out.append(f"{row['state']:<5} {row['name']:<18} {row['text']}")
        out += [f"{'':<25}- {d}" for d in row["details"][:12]]
        if len(row["details"]) > 12:
            out.append(f"{'':<25}- and {len(row['details']) - 12} more")
    out.append("\n" + ("superX works on this cluster." if result["ok"] else "superX has a defect on this cluster. Please open an issue in the repository with this text."))
    if any(r["state"] == "WARN" for r in result["rows"]):
        out.append("WARN means that a part could not be read or was not recognised. The rest of the report is still correct.")
    return "\n".join(out)


def find_path(cluster, target: str, namespaces) -> dict:
    """service/web -> the path. The kind can be written as kubectl allows it: svc, ing, gtw or the full plural."""
    kind, slash, name = target.lower().partition("/")
    if not slash or not name:
        raise ValueError("write the object as kind/name, for example service/web")
    short = {"svc": "services", "ing": "ingresses", "gtw": "gateways", "route": "openshiftroutes"}
    report = scan(cluster, logs=False)
    paths = Paths(View(cluster, report))
    plural = short.get(kind, kind)

    def fits(ref):
        resource, ns, own = ref.split("/", 2)
        plain = resource.removeprefix("cr:")
        same = plain in (plural, plural + "s", plural + "es") or plain.split(".")[0] in (plural, plural + "s", plural.removesuffix("y") + "ies")
        return same and own == name and (not namespaces or ns in namespaces) and not ref.startswith("pods/")
    found = [ref for ref in {**paths.by_ref, **dict.fromkeys(r for r in paths.v.refs if r.split("/", 1)[0] in FOCUS)} if fits(ref)]
    if not found:
        raise ValueError(f"no traffic path for {target}{' in ' + ', '.join(namespaces) if namespaces else ''}. Check the name and the namespace.")
    if len(found) > 1:
        raise ValueError(f"{target} exists more than once ({', '.join(found)}). Give the namespace with -n.")
    result = paths.focus(found[0])
    if not result:
        raise ValueError(f"{target} has no rules or listeners, so there is no path.")
    return result


def path_text(path, text) -> str:
    color = {"ok": "1;32", "warn": "1;33", "bad": "1;31"}
    out = [text.paint(f"{path['kind']} {path['title']}", "1"), text.paint(path["verdict"], color[path["state"]]), ""]
    by = {n["id"]: n for n in path["nodes"]}
    arrows = {}
    for edge in path["edges"]:
        arrows.setdefault(edge["from"], []).append(edge)

    printed = set()

    def draw(ident, depth, edge):
        n = by[ident]
        state = "bad" if edge and edge["state"] == "bad" else n["state"]
        way = f"-- {edge['label'] or 'to'} --{'X' if edge['state'] == 'bad' else ''}> " if edge else ""
        line = f"{'  ' * depth}{way}{text.paint(n['kind'] + ' ' + clean(n['title']), color[state])}"
        facts = ", ".join(f"{a.lower()} {b}" for a, b in n["facts"] if a in ("Ports", "Address", "Listens on", "Node", "Controller", "Served by", "Host"))
        out.append(line + (f"  ({clean(facts)})" if facts else ""))
        note = (edge or {}).get("note") or n["note"]
        if note:
            out.append(f"{'  ' * depth}   {text.paint('! ' + clean(note), color['bad' if state == 'bad' else 'warn'])}")
        if edge and edge["state"] == "bad" or not arrows.get(ident):
            return  # nothing passes here
        if ident in printed:
            out.append(f"{'  ' * (depth + 1)}(continues as shown above)")
            return
        printed.add(ident)
        for nxt in arrows[ident]:
            draw(nxt["to"], depth + 1, nxt)
    targets = {e["to"] for e in path["edges"]}
    for n in path["nodes"]:
        if n["id"] not in targets:
            draw(n["id"], 0, None)
    out += ["", text.paint("What happens to a request", "1;4"), *[text.wrap(f"{i}. {name}: {words}", 3, "") for i, (name, words) in enumerate(path["steps"], 1)], "", text.paint("Test it yourself", "1;4"),
            *["  " + clean(c) for c in path["tests"]]]
    return "\n".join(out)
