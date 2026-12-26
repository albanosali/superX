"""Turns a Report into text, Markdown, JSON or HTML."""

from __future__ import annotations

import html
import json
import re
import shutil
import textwrap

from . import __version__
from .models import AREAS, Severity, clean

COLORS = {"CRITICAL": "1;97;41", "HIGH": "1;31", "MEDIUM": "1;33", "LOW": "1;36", "INFO": "2"}


class Text:
    """Report for the terminal."""

    def __init__(self, color=True, detail="auto", width=None):
        self.color, self.detail = color, detail
        self.width = min(max(width or shutil.get_terminal_size((100, 24)).columns, 60), 120)

    def paint(self, text, code):
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def wrap(self, text, indent=4, first=None):
        lead = " " * indent
        lines = textwrap.wrap(text, self.width, initial_indent=lead if first is None else first, subsequent_indent=lead,
                              break_long_words=False, break_on_hyphens=False) or [""]
        joined = "\n".join(lines)
        # commands in backticks may run over several lines
        return re.sub(r"`([^`]+)`", lambda m: re.sub(r"[^\n]+", lambda x: self.paint(x.group(0), "36"), m.group(0)), joined) \
            if self.color else joined

    def heading(self, text):
        return "\n" + self.paint(f"── {text} ".ljust(self.width, "─"), "1")

    def is_full(self, finding) -> bool:
        if self.detail == "auto":
            return finding.severity >= Severity.MEDIUM and not finding.caused_by
        return self.detail == "full"

    def finding(self, number, f) -> str:
        k = f.knowledge
        out = ["", f"{self.paint(f' {f.severity} ', COLORS[str(f.severity)])} {self.paint(f'[{number}] {k.title}', '1')}",
               f"    {f.target}  {self.paint(f'({f.id})', '2')}"]
        if not self.is_full(f):
            out = [f"{self.paint(f'{f.severity}'.ljust(8), COLORS[str(f.severity)])} [{number}] {f.target}",
                   self.wrap(f"{f.summary} ({f.id})")]
            if f.caused_by:
                out.append(self.wrap("caused by: " + ", ".join(f"{x['id']} {x['target']}" for x in f.caused_by)))
            return "\n".join(out)

        def section(name, items, bullet="-", command=False, repaint=None):
            items = [i for i in items if i]
            if not items:
                return
            out.append("\n  " + self.paint(name, "1;4"))
            count = 0
            for item in items:
                if command:
                    out.append("    " + (self.paint(item, "2") if item.startswith("#") else self.paint("$ ", "2") + self.paint(item, "36")))
                    continue
                count += 1
                mark = f"    {count}. " if bullet == "1" else f"    {bullet} "
                text = self.wrap(item, len(mark), mark)
                out.append(self.paint(text, repaint) if repaint else text)

        out.append("\n  " + self.paint("What is wrong", "1;4"))
        out.append(self.wrap(f.summary))
        out.append(self.wrap(k.what))
        names = f.affected_names()
        if names and names != [f.name]:
            more = f" and {len(names) - 8} more" if len(names) > 8 else ""
            out.append(self.wrap(f"affected: {', '.join(names[:8])}{more}"))
        if f.caused_by:
            out.append(self.wrap("caused by: " + ", ".join(f"{x['id']} {x['target']}" for x in f.caused_by)))
        section("Evidence from the cluster", f.evidence)
        if f.log:
            out.append("\n  " + self.paint(f"Last log lines of {f.log_from[1]} ({f.log_from[2]})", "1;4"))
            out += ["    " + self.paint("| ", "2") + clean(line)[: self.width - 6] for line in f.log]
        out += ["\n  " + self.paint("How it works", "1;4"), self.wrap(k.how)]
        section("Common causes", k.causes)
        section("Check it yourself", f.diagnose_steps(), command=True)
        section("How to fix it", f.fix_steps(), bullet="1")
        section("Check that it is fixed", f.verify_steps(), command=True)
        section("Read more", k.docs)
        return "\n".join(out)

    def render(self, r) -> str:
        meta, counts = r.meta, r.by_severity()
        out = [self.paint(f"superX {__version__}", "1") + "  Kubernetes troubleshooting report", "",
               f"  cluster     {meta.get('context') or '-'} ({meta.get('server')})",
               f"  version     {meta.get('version') or 'unknown'}",
               f"  platform    {r.platform.name if r.platform else 'unknown'}",
               f"  collected   {(meta.get('collectedAt') or '')[:19].replace('T', ' ')} UTC",
               f"  scope       {', '.join(meta['selected']) if meta.get('selected') else 'all namespaces'}",
               "  objects     " + ", ".join(f"{v} {k}" for k, v in r.counts.items()),
               "  result      " + ("  ".join(self.paint(f"{v} {k}", COLORS[k]) for k, v in counts.items() if v) or
                                   self.paint("no problems found", "1;32"))]
        roots = [f for f in r.findings if not f.caused_by]
        results = [f for f in r.findings if f.caused_by]
        numbers = {id(f): i for i, f in enumerate(r.findings, 1)}
        for title, group in (
            ("Problems to fix", [f for f in roots if f.severity >= Severity.MEDIUM]),
            ("Results of the problems above (they normally go away by themselves)", results),
            ("Smaller points and recommendations", [f for f in roots if f.severity < Severity.MEDIUM]),
        ):
            if group:
                out.append(self.heading(title))
                out += [self.finding(numbers[id(f)], f) for f in group]
        if r.custom:
            out.append(self.heading(f"Custom resources: {len(r.custom)} CRDs, {sum(x['objects'] for x in r.custom)} objects inspected"))
            rows = r.custom if self.detail == "full" else [x for x in r.custom if x["objects"] or x["error"]]
            size = max((len(x["crd"]) for x in rows), default=0)
            for row in rows:
                state = row["error"] and f"not read: {row['error']}" or (
                    f"{row['objects']} objects, {row['withProblems'] or 'none'} with problems" if row["objects"] else "no objects")
                color = "1;33" if row["error"] or row["withProblems"] else "2"
                out.append(f"  {clean(row['crd']).ljust(size)}  {self.paint(clean(state), color)}")
            if len(rows) < len(r.custom):
                out.append(f"  {len(r.custom) - len(rows)} more CRDs have no objects.")
        if r.skipped or r.unreadable:
            out.append(self.heading("Not checked"))
            out += [self.wrap(f"{name}: {reason}", 6, "    could not read ") for name, reason in r.unreadable.items()]
            by_reason = {}
            for check_id, reason in r.skipped.items():
                by_reason.setdefault(reason, []).append(check_id)
            out += [self.wrap(f"{', '.join(ids)}  <-  {reason}", 6, "    ") for reason, ids in by_reason.items()]
        out.append("")
        if r.hidden:
            out.append(f"{r.hidden} findings are hidden by --min-severity.")
        if r.findings and self.detail != "full":
            out.append("More: `superx scan --detail full` or `superx explain <ID>`.")
        return "\n".join(out)


def to_json(r) -> str:
    return json.dumps({
        "superx": __version__, "cluster": {k: r.meta.get(k) for k in ("context", "server", "version", "collectedAt", "selected")},
        "summary": r.by_severity(), "hidden": r.hidden, "objects": r.counts, "platform": vars(r.platform) if r.platform else None, "notChecked": r.skipped, "unreadable": r.unreadable, "customResources": r.custom,
        "findings": [f.to_dict() for f in r.findings]}, indent=2, ensure_ascii=False)


def fence(lines) -> str:
    body = "\n".join(clean(x) for x in lines)
    marks = "`" * max(3, max((len(m) for m in re.findall(r"`+", body)), default=0) + 1)
    return f"{marks}text\n{body}\n{marks}"


def md(text) -> str:
    """Escape text from the cluster, but keep commands in backticks."""
    parts = re.split(r"(`[^`]+`)", clean(text))
    return "".join(p if p.startswith("`") and p.endswith("`") and len(p) > 1 else re.sub(r"([\\*_\[\]<>|#])", r"\\\1", p) for p in parts)


def to_markdown(r) -> str:
    meta = r.meta
    out = ["# superX report", "", f"- Cluster: {md(meta.get('context') or '-')} (Kubernetes {md(meta.get('version') or 'unknown')})",
           f"- Platform: {r.platform.name if r.platform else 'unknown'}",
           f"- Collected: {(meta.get('collectedAt') or '')[:19].replace('T', ' ')} UTC",
           "- Result: " + (", ".join(f"{v} {k}" for k, v in r.by_severity().items() if v) or "no problems found"), ""]
    if r.findings:
        out += ["| # | Severity | Object | Problem | Caused by |", "|---|---|---|---|---|"]
        for i, f in enumerate(r.findings, 1):
            out.append(f"| {i} | {f.severity} | {md(f.target)} | {md(f.summary)} (`{f.id}`) | {md(', '.join(x['id'] for x in f.caused_by))} |")
    for i, f in enumerate(r.findings, 1):
        k = f.knowledge
        out += ["", f"## {i}. {k.title}", "", f"**{f.severity}** · {md(f.target)} · `{f.id}`", "", f"{md(f.summary)} {k.what}", ""]
        if f.affected_names() not in ([], [f.name]):
            out += [f"Affected: {md(', '.join(f.affected_names()))}", ""]
        if f.evidence:
            out += ["**Evidence**", "", fence(f.evidence), ""]
        if f.log:
            out += ["**Last log lines**", "", fence(f.log), ""]
        out += ["**How it works**", "", k.how, "", "**Check it yourself**", "", fence(f.diagnose_steps()), "", "**How to fix it**", ""]
        out += [f"{n}. {md(s)}" for n, s in enumerate(f.fix_steps(), 1)]
        out += ["", "**Check that it is fixed**", "", fence(f.verify_steps()), "", "**Read more**", "", *[f"- <{u}>" for u in k.docs]]
    if r.custom:
        out += ["", "## Custom resources", "", "| CRD | Version | Objects | With problems | Note |", "|---|---|---|---|---|",
                *[f"| {md(x['crd'])} | {md(x['version'])} | {x['objects']} | {x['withProblems']} | {md(x['error'])} |" for x in r.custom]]
    if r.skipped or r.unreadable:
        out += ["", "## Not checked", "", *[f"- could not read {n}: {md(why)}" for n, why in r.unreadable.items()], *[f"- `{i}`: {md(why)}" for i, why in r.skipped.items()]]
    return "\n".join(out) + "\n"


CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1c2330;--soft:#5a6475;--line:#dfe3ea;--code:#eef1f6;--critical:#a3123a;--high:#c2410c;--medium:#8a6100;--low:#0b6b8a;--info:#5a6475}
@media(prefers-color-scheme:dark){:root{--bg:#12161d;--card:#1a202a;--ink:#e6e9ef;--soft:#9aa5b8;--line:#2c3543;--code:#111720;--critical:#ff7a9c;--high:#ff9a62;--medium:#e8bd4a;--low:#63c5e3;--info:#9aa5b8}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,sans-serif}
main{max-width:900px;margin:0 auto;padding:28px 16px 60px}h1{margin:0 0 4px;font-size:1.6rem}h2{font-size:1.1rem;margin:34px 0 10px}
h3{font-size:.95rem;margin:18px 0 4px}.meta{color:var(--soft)}.sum{display:flex;flex-wrap:wrap;gap:8px;margin:18px 0}
.sum button{border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:8px;padding:8px 14px;font:inherit;cursor:pointer}
.sum button[aria-pressed=false]{opacity:.4}.sum b{font-size:1.2rem;margin-right:6px}
details{background:var(--card);border:1px solid var(--line);border-radius:8px;margin:8px 0}summary{cursor:pointer;padding:12px 14px;display:grid;gap:2px}
summary::-webkit-details-marker{display:none}.top{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}.sev{font-weight:700;font-size:.78rem}
.CRITICAL{color:var(--critical)}.HIGH{color:var(--high)}.MEDIUM{color:var(--medium)}.LOW{color:var(--low)}.INFO{color:var(--info)}
.obj{color:var(--soft);font-size:.9rem;overflow-wrap:anywhere}.body{padding:0 14px 16px;border-top:1px solid var(--line)}
pre{background:var(--code);padding:10px 12px;border-radius:6px;overflow-x:auto;font-size:.84rem;margin:6px 0;white-space:pre-wrap;overflow-wrap:anywhere}
.table{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:.88rem}td,th{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line)}
code{background:var(--code);border-radius:4px;padding:1px 4px;font-size:.88em;overflow-wrap:anywhere}p{margin:6px 0}li{margin:4px 0}a{color:var(--low);overflow-wrap:anywhere}
"""
SCRIPT = """
document.querySelectorAll('.sum button').forEach(b=>b.addEventListener('click',()=>{
const on=b.getAttribute('aria-pressed')!=='true';b.setAttribute('aria-pressed',on);
document.querySelectorAll('details[data-sev='+b.dataset.sev+']').forEach(d=>d.hidden=!on)}));
"""


def to_html(r) -> str:
    def esc(text):
        return html.escape(clean(text))

    def rich(text):
        return re.sub(r"`([^`]+)`", r"<code>\1</code>", esc(text))

    def pre(lines):
        return "<pre>" + "\n".join(esc(x) for x in lines) + "</pre>"

    def card(f, opened):
        k = f.knowledge
        body = [f"<p>{rich(f.summary)} {esc(k.what)}</p>"]
        if f.caused_by:
            body.append("<p><b>Caused by:</b> " + ", ".join(f"<code>{esc(x['id'])}</code> {esc(x['target'])}" for x in f.caused_by) + "</p>")
        if f.affected_names() not in ([], [f.name]):
            body.append(f"<p><b>Affected:</b> {esc(', '.join(f.affected_names()))}</p>")
        if f.evidence:
            body.append("<h3>Evidence from the cluster</h3>" + pre(f.evidence))
        if f.log:
            body.append(f"<h3>Last log lines of {esc(f.log_from[1])}</h3>" + pre(f.log))
        body.append(f"<h3>How it works</h3><p>{esc(k.how)}</p>")
        body.append("<h3>Common causes</h3><ul>" + "".join(f"<li>{rich(x)}</li>" for x in k.causes) + "</ul>")
        body.append("<h3>Check it yourself</h3>" + pre(f.diagnose_steps()))
        body.append("<h3>How to fix it</h3><ol>" + "".join(f"<li>{rich(x)}</li>" for x in f.fix_steps()) + "</ol>")
        body.append("<h3>Check that it is fixed</h3>" + pre(f.verify_steps()))
        body.append("<h3>Read more</h3><ul>" + "".join(f'<li><a href="{esc(u)}">{esc(u)}</a></li>' for u in k.docs) + "</ul>")
        return (f'<details data-sev="{f.severity}"{" open" if opened else ""}><summary><span class="top"><span class="sev {f.severity}">'
                f'{f.severity}</span><b>{esc(k.title)}</b></span><span class="obj">{esc(f.target)} · {esc(f.id)}</span></summary>'
                f'<div class="body">{"".join(body)}</div></details>')

    meta = r.meta
    parts = []
    roots = [f for f in r.findings if not f.caused_by]
    for title, group in (("Problems to fix", [f for f in roots if f.severity >= Severity.MEDIUM]),
                         ("Results of the problems above", [f for f in r.findings if f.caused_by]),
                         ("Smaller points and recommendations", [f for f in roots if f.severity < Severity.MEDIUM])):
        if group:
            parts.append(f"<h2>{title}</h2>" + "".join(card(f, title == "Problems to fix" and i == 0) for i, f in enumerate(group)))
    if r.custom:
        parts.append("<h2>Custom resources</h2><div class=table><table><tr><th>CRD<th>Objects<th>With problems<th>Note</tr>" + "".join(
            f"<tr><td>{esc(x['crd'])}<td>{x['objects']}<td>{x['withProblems']}<td>{esc(x['error'])}</tr>" for x in r.custom) + "</table></div>")
    if r.skipped or r.unreadable:
        parts.append("<h2>Not checked</h2><ul>" + "".join(f"<li>could not read {esc(n)}: {esc(w)}</li>" for n, w in r.unreadable.items()) + "".join(f"<li><code>{esc(i)}</code> {esc(w)}</li>" for i, w in r.skipped.items()) + "</ul>")
    buttons = "".join(f'<button aria-pressed="true" data-sev="{k}"><b>{v}</b><span class="sev {k}">{k}</span></button>'
                      for k, v in r.by_severity().items() if v)
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>superX report</title><style>{CSS}</style></head><body><main><h1>superX report</h1>"
            f'<p class="meta">{esc(meta.get("context") or "-")} · Kubernetes {esc(meta.get("version") or "unknown")} · '
            f'{esc((meta.get("collectedAt") or "")[:16].replace("T", " "))} UTC</p><div class="sum">{buttons or "<b>No problems found</b>"}</div>'
            f"{''.join(parts)}</main><script>{SCRIPT}</script></body></html>")


def explain(k, color=True, width=None) -> str:
    text = Text(color, width=width)

    def block(title, items, numbered=False):
        rows = [text.wrap(x, 4 if x.startswith(" ") else 6, f"    {f'{i}.' if numbered else '-'} ") for i, x in enumerate(items, 1)]
        return [f"\n  {text.paint(title, '1;4')}", *rows]

    example = {"{ns}": "<namespace>", "{name}": "<name>", "{pod}": "<pod>", "{container}": "<container>", "{node}": "<node>", "{kind}": "<kind>"}

    def fill(value):
        for mark, word in example.items():
            value = value.replace(mark, word)
        return value

    out = [f"{text.paint(k.id, '1')}  {k.title}", f"  {AREAS[k.area]}, default severity {k.severity}",
           f"\n  {text.paint('What it means', '1;4')}", text.wrap(k.what), f"\n  {text.paint('How it works', '1;4')}", text.wrap(k.how),
           *block("Common causes", k.causes), f"\n  {text.paint('Check it yourself', '1;4')}", *[f"    {fill(x)}" for x in k.diagnose]]
    out += block("How to fix it", [fill(x) for x in k.fix], True) if k.fix else [
        f"\n  {text.paint('How to fix it', '1;4')}", text.wrap("The repair depends on the cause. `superx scan` gives the steps for your case.")]
    out += [f"\n  {text.paint('Check that it is fixed', '1;4')}", *[f"    {fill(x)}" for x in k.verify], *block("Read more", k.docs)]
    return "\n".join(out)
