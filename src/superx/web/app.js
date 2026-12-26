"use strict";
// Text from the cluster is only ever set with textContent, never as HTML.
const LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const WORDS = {CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low", INFO: "Info"};
const $ = id => document.getElementById(id);
const main = $("main");
const S = {cluster: load("cluster", ""), state: null, ns: load("ns", ""), open: new Set(), table: {}, issues: {level: "", area: "", roots: false, text: ""}, range: load("range", "24h"), skew: 0, checks: null, logs: null};
let shown = 0, scanId = -1, stopFleet = null;

function load(name, fallback) { try { return localStorage.getItem("superx." + name) ?? fallback; } catch { return fallback; } }
function save(name, value) { try { localStorage.setItem("superx." + name, value); } catch { /* private mode */ } }

function build(node, attrs, children) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (k === "style") for (const [p, x] of Object.entries(v)) node.style.setProperty(p, x);
    else node.setAttribute(k === "cls" ? "class" : k, v === true ? "" : v);
  }
  node.append(...children.flat(3).filter(c => c !== null && c !== undefined && c !== false).map(c => c instanceof Node ? c : String(c)));
  return node;
}
const h = (tag, attrs, ...children) => build(document.createElement(tag), attrs, children);
const g = (tag, attrs, ...children) => build(document.createElementNS("http://www.w3.org/2000/svg", tag), attrs, children);
const hex = level => h("i", {cls: "hex " + (level || "ok"), "aria-hidden": "true"});
const sev = level => h("span", {cls: "sev"}, hex(level), WORDS[level] || "No issues");
const link = ref => "#/o/" + encodeURIComponent(ref);
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const now = () => Date.now() / 1000 + S.skew;
const stamp = t => typeof t === "string" ? Date.parse(t) / 1000 : t;
function span(seconds) {
  seconds = Math.max(0, seconds);
  for (const [size, unit] of [[86400, "d"], [3600, "h"], [60, "m"]]) if (seconds >= size) return Math.floor(seconds / size) + unit;
  return Math.floor(seconds) + "s";
}
const ago = t => t ? span(now() - stamp(t)) + " ago" : "";
const clock = t => new Date(stamp(t) * 1000).toLocaleString([], {month: "short", day: "numeric", hour: "2-digit", minute: "2-digit"});

async function api(path, options) {
  const answer = await fetch("/api/" + path + (path.includes("?") ? "&" : "?") + "c=" + encodeURIComponent(S.cluster), options);
  if (answer.status === 401) { location.reload(); throw new Error("Sign in again."); }
  const body = await answer.json();
  if (!answer.ok) throw new Error(body.error || "The request failed.");
  return body;
}

// text with `commands` in backticks
const rich = text => text.split(/(`[^`]+`)/).map(p => p.length > 2 && p.startsWith("`") && p.endsWith("`") ? h("code", null, p.slice(1, -1)) : p);
function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
  const area = h("textarea", null, text);  // http://<machine-ip> is not a secure context, so the clipboard API is missing there
  document.body.append(area); area.select(); document.execCommand("copy"); area.remove();
  return Promise.resolve();
}
function command(text) {
  if (text.startsWith("#")) return h("div", {cls: "cmd note"}, text.slice(1).trim());
  return h("div", {cls: "cmd"}, h("code", null, text), h("button", {onclick: e => copyText(text).then(() => {
    e.target.textContent = "Copied"; setTimeout(() => { e.target.textContent = "Copy"; }, 1500); })}, "Copy"));
}
const list = (items, tag = "ul") => h(tag, {cls: "facts"}, items.map(i => h("li", null, rich(i))));
const docs = urls => h("ul", null, urls.map(u => h("li", null, h("a", {href: u, target: "_blank", rel: "noreferrer noopener"}, u.replace("https://", "")))));
function pick(options, value, change, label) {
  return h("div", {cls: "pick", role: "group", "aria-label": label}, options.map(([id, text]) =>
    h("button", {"aria-pressed": String(id === value), onclick: () => change(id)}, text)));
}
const choose = (id, label, options, value, change) => h("select", {id, "aria-label": label, onchange: e => change(e.target.value)},
  options.map(([v, t]) => h("option", {value: v, selected: v === value}, t)));

function tip(event, title, lines) {
  const box = $("tip");
  if (!title) { box.hidden = true; return; }
  box.replaceChildren(h("b", null, title), ...lines.filter(Boolean).map(l => h("div", null, l)));
  box.hidden = false;
  box.style.left = Math.max(8, Math.min(innerWidth - box.offsetWidth - 10, event.clientX + 16)) + "px";
  box.style.top = Math.max(8, Math.min(innerHeight - box.offsetHeight - 10, event.clientY + 18)) + "px";
}

// ------------------------------------------------------------------ frame
function frame() {
  const s = S.state, c = s.cluster;
  const status = s.scanning ? "Scanning now" : s.bundle ? `Support bundle from ${clock(s.cluster.collected)}` : s.snapshot ? "Saved snapshot" : `Scanned ${ago(s.lastTry)}, next in ${span(s.nextScan - now())}`;
  $("where").replaceChildren(h("b", null, c ? `${c.context} on ${s.platform.id === "vanilla" ? "Kubernetes" : s.platform.name} ${c.version || ""}` : "Waiting for the first scan"),
    h("span", {cls: s.error ? "bad" : ""}, s.error ? "Cluster not reachable" : status));
  $("scan").disabled = s.scanning; $("scan").textContent = s.scanning ? "Scanning" : "Scan now"; $("scan").hidden = s.snapshot;
}
function menus() {
  const s = S.state;
  if (!s.ready) return;
  const [page, arg] = route();
  const open = new Set([...document.querySelectorAll("#nav details")].filter(d => d.open).map(d => d.dataset.group));
  const first = !$("nav").childElementCount;
  const total = LEVELS.slice(0, 3).reduce((n, l) => n + s.severities[l], 0);
  const active = page === "t" ? arg : page === "o" ? arg.split("/")[0] : page;
  const item = (href, id, label, count, level, hint) => h("a", {href, title: hint, "aria-current": active === id ? "page" : null, cls: count === 0 ? "zero" : ""},
    h("span", null, label), level ? hex(level) : null, count === null ? null : h("span", {cls: "n"}, count));
  $("nav").replaceChildren(...[item("#/start", "start", "Start here", null), item("#/overview", "overview", "Overview", null), item("#/issues", "issues", "Issues", total, LEVELS.find(l => s.severities[l])),
    s.snapshot ? "" : item("#/history", "history", "History", null), s.bundle ? [item("#/grep", "grep", "Search the logs", null), item("#/files", "files", "Files from the nodes", null)] : "", item("#/map", "map", "Traffic map", null), item("#/learn", "learn", "Check guide", null)].flat(2),
    ...s.menus.map(m => {
      const extra = m.group === "Network" ? item("#/net", "net", "Traffic paths", null) : null;
      const worst = LEVELS.slice(0, 3).find(l => m.items.some(i => i.worst === l));
      return h("details", {"data-group": m.group, open: first ? ["Cluster", "Workloads", "Network"].includes(m.group) || m.items.some(i => i.id === active) : open.has(m.group) || m.items.some(i => i.id === active)},
        h("summary", null, m.group, worst ? hex(worst) : null),
        extra, m.items.map(i => item("#/t/" + encodeURIComponent(i.id), i.id, i.label, i.count, LEVELS.slice(0, 3).includes(i.worst) ? i.worst : null, i.error || i.hint)));
    }));
}
function clusters() {
  const all = S.state.clusters || [];
  $("which").hidden = all.length < 2;
  if (all.length > 1 && $("cluster").childElementCount !== all.length) $("cluster").replaceChildren(...all.map(c => h("option", {value: c.id}, c.id)));
  $("cluster").value = S.cluster;
}
function namespaces() {
  const all = S.state.namespaces || [];
  if (S.ns && !all.includes(S.ns)) S.ns = "";
  $("ns").replaceChildren(h("option", {value: ""}, "All namespaces"), ...all.map(n => h("option", {value: n, selected: n === S.ns}, n)));
}
const inScope = ns => !S.ns || ns === S.ns;
const head = (title, text, ...tools) => h("div", {cls: "head"}, h("div", null, h("h1", null, title), text ? h("p", {cls: "soft"}, text) : null), h("div", {cls: "tools"}, tools));

// ------------------------------------------------------------------ start here
function go(cluster, hash) {  // open a page of another cluster
  const other = cluster !== S.cluster;
  S.cluster = cluster; save("cluster", cluster);
  if (other) { S.ns = ""; S.logs = null; }
  const same = location.hash === hash;
  if (!same) S.quiet = other;
  location.hash = hash;
  if (other) poll(true); else if (same) render(true);
}
async function start() {
  const d = await api("start"), title = Object.fromEntries(d.clusters.map(c => [c.id, c.title])), layer = Object.fromEntries(d.layers.map(l => [l.id, l])), many = d.clusters.length > 1;
  const top = d.start[0], role = c => c.role === "management" ? "Management cluster" : c.role === "workload" ? `Workload cluster of ${title[c.manager] || ""}` : "Cluster";
  const cell = (c, l) => {
    const x = c.layers.find(y => y.id === l.id);
    const text = x.worst ? plural(x.issues, "problem") : "No problem";
    return h("td", {cls: x.worst || "clear"}, h("button", {title: `${l.title} in ${c.title}: ${text}`, onclick: () => { S.issues = {level: "", area: "", roots: false, text: "", layer: l.id}; go(c.id, "#/issues"); }}, hex(x.worst || "ok"), x.worst ? h("b", null, x.issues) : "", h("span", null, x.worst ? (x.causes ? plural(x.causes, "cause") : "only results") : "clear")));
  };
  const tower = h("div", {cls: "scroll"}, h("table", {cls: "tower"}, h("thead", null, h("tr", null, h("th", {scope: "col"}, h("span", {cls: "soft"}, "Layer")), d.clusters.map(c => h("th", {scope: "col"},
      h("button", {onclick: () => go(c.id, "#/overview")}, c.title), h("small", null, role(c)), h("small", null, `${c.version || ""}, ${plural(c.nodes, "node")}, ${plural(c.pods, "Pod")}`), h("small", null, `${s0(c)} ${clock(c.collected)}`))))),
    h("tbody", null, [...d.layers].reverse().map(l => h("tr", null, h("th", {scope: "row"}, l.title, h("small", null, l.about)), d.clusters.map(c => cell(c, l)))))));
  const one = (f, n) => h("li", {cls: "first " + f.severity}, h("button", {onclick: () => { S.open.add(f.fingerprint); go(f.cluster, "#/issues/" + f.fingerprint); }},
      h("span", {cls: "rank"}, n + 1), h("span", {cls: "what"}, h("span", {cls: "t"}, f.title), h("span", {cls: "d"}, `${f.target}: ${f.summary}`))),
    h("div", {cls: "more"}, h("span", {cls: "chips"}, sev(f.severity), many ? h("span", {cls: "chip"}, f.clusterTitle) : null, h("span", {cls: "chip"}, layer[f.layer].title), f.explains ? h("span", {cls: "chip"}, `explains ${plural(f.explains, "other problem")}`) : null),
      f.fix.slice(0, 1).map(x => h("p", null, h("b", null, "Do this: "), rich(x))),
      f.elsewhere.map(x => h("p", {cls: "soft"}, h("button", {cls: "link", onclick: () => { S.open.add(x.fingerprint); go(x.cluster, "#/issues/" + x.fingerprint); }}, `${x.target} in ${title[x.cluster]}`), `. ${x.why}`))));
  const shownList = d.start.slice(0, S.allStart ? 200 : 12);
  const live = Object.entries(d.live || {});
  if (live.some(([, x]) => x.state === "starting" || x.state === "waiting")) setTimeout(() => { if (route()[0] === "start") render(); }, 5000);
  return {node: [head(top ? "Start here" : "Nothing needs a repair", top ? `${plural(d.start.length, "cause")} found in ${plural(d.clusters.length, "cluster")}. The list has only causes, not their results. The most serious come first, then the lowest layer.` : "superX found no problem of medium or higher severity."),
    h("div", {cls: "begin"}, h("section", null, h("ol", {cls: "firsts"}, shownList.map(one)), d.start.length > shownList.length ? h("button", {onclick: () => { S.allStart = true; render(); }}, `Show all ${d.start.length} causes`) : null),
      h("section", null, h("h2", null, "Layers"), h("p", {cls: "soft"}, "Read it from the bottom. A broken layer breaks what is above it."), tower,
        d.missing.length ? [h("h2", null, "Clusters without a bundle"), d.missing.map(x => h("p", null, h("span", {cls: "sev"}, hex(x.worst || "ok"), `${x.namespace}/${x.name}`), ` ${title[x.manager]} ${x.issues ? `reports ${plural(x.issues, "problem")} with it. Collect a bundle there too.` : "reports no problem with it."}`))] : null,
        live.length ? [h("h2", null, "Use kubectl on the bundles"), live.map(([id, x]) => x.state === "ready" ? [h("p", null, h("b", null, title[id]), " runs as a Kubernetes API on the machine of superX."), command(`export KUBECONFIG=${x.kubeconfig}`)]
          : h("p", {cls: x.state === "failed" ? "bad" : "soft"}, `${title[id]}: ${{waiting: "waits for its turn", starting: "is starting. The import takes from some seconds to some minutes", failed: "could not be started. " + x.error, stopped: "was stopped"}[x.state]}`))] : null))]};
}
const s0 = c => c.source ? "Collected" : "Read";

// ------------------------------------------------------------------ files of a bundle
const colorLine = (text, words) => { const at = text.toLowerCase().indexOf(words.toLowerCase()); return at < 0 || !words ? text : [text.slice(0, at), h("mark", null, text.slice(at, at + words.length)), text.slice(at + words.length)]; };
async function grep(arg) {
  const out = h("div", {"aria-live": "polite"}), words = arg || S.words || "", box = h("input", {id: "g-text", type: "search", value: words, placeholder: "For example x509 or a Pod name", "aria-label": "Text to find"});
  const only = choose("g-only", "Which clusters", [["", "All clusters"], ...S.state.clusters.map(c => [c.id, c.id])], S.grepOnly || "", v => { S.grepOnly = v; });
  const run = async () => {
    const q = S.words = box.value.trim();
    if (q.length < 3) { out.replaceChildren(h("p", {cls: "empty"}, "Write at least 3 letters.")); return; }
    out.replaceChildren(h("p", {cls: "soft"}, "Searching"));
    try {
      const d = await api(`grep?q=${encodeURIComponent(q)}&only=${encodeURIComponent(S.grepOnly || "")}`);
      if (d.error) throw new Error(d.error);
      out.replaceChildren(h("p", {cls: "soft"}, `${plural(d.hits.reduce((n, x) => n + x.count, 0), "line")} in ${plural(d.hits.length, "file")}, ${plural(d.files, "file")} searched${d.more ? ". There is more: use a longer text" : ""}.`),
        ...d.hits.sort((a, b) => b.count - a.count).map(x => h("section", {cls: "hit"}, h("p", null, S.state.clusters.length > 1 ? h("span", {cls: "chip"}, x.cluster) : null, " ", h("button", {cls: "link", onclick: () => go(x.cluster, link(x.ref))}, x.source), h("span", {cls: "soft"}, ` ${plural(x.count, "line")}${x.count > x.lines.length ? `, the last ${x.lines.length} are shown` : ""}. `),
          h("button", {cls: "link", onclick: () => go(x.cluster, "#/file/" + encodeURIComponent(x.file))}, "Open the file")), h("pre", null, x.lines.map(([n, t]) => [h("span", {cls: "k"}, String(n).padStart(6) + "  "), colorLine(t, q), "\n"])))));
    } catch (e) { out.replaceChildren(h("p", {cls: "bad"}, e.message)); }
  };
  box.addEventListener("keydown", e => { if (e.key === "Enter") run(); });
  const ideas = ["x509", "timeout", "denied", "no such host", "connection refused", "panic:", "level=error"];
  return {node: [head("Search the logs", "This looks in every Pod log and every file from the nodes, in all clusters. Passwords and tokens are masked."), h("div", {cls: "tools"}, box, S.state.clusters.length > 1 ? only : null, h("button", {cls: "solid", onclick: run}, "Search")),
    h("p", {cls: "chips"}, ideas.map(x => h("button", {cls: "chip", onclick: () => { box.value = x; run(); }}, x))), out], after: () => { if (words) run(); }};
}
async function files() {
  const d = await api("files"), nodes = Object.entries(d.nodes), size = n => n > 1e6 ? (n / 1e6).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1000)) + " kB";
  return {node: [head("Files from the nodes", `${d.source}. The collector started a Pod on each node to read them.`), nodes.length ? nodes.map(([n, list]) => h("section", {cls: "gapped"}, h("h2", null, h("a", {href: link("nodes//" + n)}, n)),
      h("div", {cls: "chips"}, list.map(x => h("a", {cls: "chip", href: "#/file/" + encodeURIComponent(x.path)}, x.name, h("span", {cls: "soft"}, size(x.size))))))) : h("p", {cls: "empty"}, "This bundle has no files from the nodes."),
    d.problems.length ? [h("h2", {cls: "gapped"}, "What the collector could not read"), h("div", {cls: "scroll"}, h("table", null, h("tbody", null, d.problems.map(([f, t]) => h("tr", null, h("td", null, f), h("td", null, t))))))] : null]};
}
async function file(path) {
  const d = await api("file?path=" + encodeURIComponent(path)), out = h("pre", {cls: "tall"}, d.text), box = h("input", {id: "file-text", type: "search", placeholder: "Show only lines with", "aria-label": "Show only lines with", oninput: () => {
    const q = box.value.toLowerCase(); out.textContent = q ? d.text.split("\n").filter(l => l.toLowerCase().includes(q)).join("\n") || "No line has this text." : d.text; }});
  return {node: [head(path.split("/").pop(), path, box), h("p", {cls: "soft"}, "At most the last 2 MB. Passwords and tokens are masked."), out], after: () => { out.scrollTop = out.scrollHeight; }};
}

// ------------------------------------------------------------------ overview
async function overview() {
  const [fleet, found, past] = await Promise.all([api("fleet"), api("findings"), api("history?range=24h")]);
  const s = S.state, roots = found.findings.filter(f => !f.causedBy.length && inScope(f.namespace));
  const urgent = roots.filter(f => LEVELS.indexOf(f.severity) < 3);
  const verdict = s.severities.CRITICAL ? "The cluster needs help now" : s.severities.HIGH ? "Some things are broken" : s.severities.MEDIUM ? "It works, with weak points" : "Everything runs well";
  const stage = h("div", {id: "stage"}, h("canvas", {role: "img", "aria-label": `${fleet.pods.length} Pods on ${fleet.nodes.length} nodes. The Pods menu shows them as a table.`}),
    h("div", {cls: "key"}, [["ok", "Working"], ["CRITICAL", "Critical"], ["HIGH", "High"], ["MEDIUM", "Medium"], ["LOW", "Low"], ["wait", "Starting"], ["done", "Finished"]].map(([c, t]) => h("span", null, h("i", {cls: "hex " + c}), t))));
  const feed = past.issues.flatMap(i => [{at: i.first_seen, i, gone: false}, ...(i.resolved ? [{at: i.resolved, i, gone: true}] : [])])
    .filter(x => x.at >= past.since && inScope(x.i.namespace) && !["LOW", "INFO"].includes(x.i.severity)).sort((a, b) => b.at - a.at).slice(0, 9);
  return {
    node: [h("section", {id: "fleet"}, h("div", {id: "verdict"},
      h("div", {cls: "score"}, s.score, h("small", null, "of 100")), h("h1", null, verdict), h("p", {cls: "soft"}, "Health falls with each cause that is not fixed."),
      h("div", {cls: "levels"}, LEVELS.map(l => h("a", {href: "#/issues", onclick: () => { S.issues.level = l; }}, hex(l), h("b", null, s.severities[l]), WORDS[l])))), stage),
      h("div", {cls: "duo"},
        h("section", null, h("h2", null, "Fix first"), urgent.length ? urgent.slice(0, 9).map(f => issueLine(f)) : h("p", {cls: "empty"}, "No serious problem was found."),
          urgent.length > 9 ? h("p", null, h("a", {href: "#/issues"}, `Show all ${urgent.length} causes`)) : null),
        h("section", null, h("h2", null, "Issues in the last 24 hours"), columns(past, 150, 520), h("h2", null, "What changed"),
          feed.length ? feed.map(x => h("a", {cls: "line", href: x.gone ? "#/history" : "#/issues/" + x.i.fingerprint}, hex(x.gone ? "ok" : x.i.severity),
            h("span", {cls: "t"}, x.gone ? "Solved" : "New", ": ", x.i.target), h("span", {cls: "when"}, ago(x.at)), h("span", {cls: "d"}, x.i.summary)))
            : h("p", {cls: "empty"}, "Nothing has changed.")))],
    after: () => { stopFleet = drawFleet(stage, fleet); }
  };
}
const issueLine = f => h("a", {cls: "line", href: "#/issues/" + f.fingerprint}, hex(f.severity), h("span", {cls: "t"}, f.title),
  h("span", {cls: "when"}, f.firstSeen ? "for " + span(now() - f.firstSeen) : ""), h("span", {cls: "d"}, `${f.kind} ${f.namespace && f.kind !== "Namespace" ? f.namespace + "/" : ""}${f.name}: ${f.summary}`));

// Each node is a large hexagon, each Pod a small one inside it.
function drawFleet(stage, data) {
  const canvas = stage.querySelector("canvas"), pen = canvas.getContext("2d"), css = getComputedStyle(document.documentElement);
  const color = Object.fromEntries([...LEVELS, "ok", "wait", "done", "line", "hull", "ink", "soft", "lilac", "well"].map(n => [n, css.getPropertyValue("--" + n).trim()]));
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const groups = data.nodes.map(n => ({...n, pods: data.pods.filter(p => p.node === n.name)}));
  const lost = data.pods.filter(p => !data.nodes.some(n => n.name === p.node));
  if (lost.length) groups.push({name: "Waiting for a node", state: "", waiting: true, pods: lost});
  for (const x of groups) x.pods.sort((a, b) => a.ns.localeCompare(b.ns) || a.name.localeCompare(b.name));
  let cells = [], hover = null, timer = 0, alive = true;

  function spiral(n) {  // axial coordinates, ring by ring from the middle
    const out = [[0, 0]], dirs = [[1, 0], [0, 1], [-1, 1], [-1, 0], [0, -1], [1, -1]];
    for (let ring = 1; out.length < n; ring++) {
      let q = 0, r = -ring;
      for (const [dq, dr] of dirs) for (let i = 0; i < ring; i++) { out.push([q, r]); q += dq; r += dr; }
    }
    return out.slice(0, n);
  }
  const ringOf = n => { let k = 0; while (1 + 3 * k * (k + 1) < n) k++; return k; };
  function path(x, y, r) { pen.beginPath(); for (let i = 0; i < 6; i++) pen.lineTo(x + r * Math.cos(Math.PI / 3 * i - Math.PI / 6), y + r * Math.sin(Math.PI / 3 * i - Math.PI / 6)); pen.closePath(); }

  function layout() {
    const w = stage.clientWidth, tall = stage.clientHeight, dpr = Math.min(devicePixelRatio || 1, 2);
    canvas.width = w * dpr; canvas.height = tall * dpr; pen.setTransform(dpr, 0, 0, dpr, 0, 0);
    cells = [];
    const n = groups.length || 1;
    let best = {r: 0};
    for (let cols = 1; cols <= n; cols++) {
      const rows = Math.ceil(n / cols), r = Math.min(w / cols / 1.9, (tall - 40) / rows / 2.35);
      if (r > best.r) best = {r, cols, rows};
    }
    const rings = Math.max(1, ...groups.map(x => ringOf(x.pods.length))), R = Math.min(best.r, 190);
    // the same cell size in every node, so that a full node looks full
    const size = Math.min(26, R * .86 / (rings * 1.732 + 1));
    groups.forEach((x, i) => {
      const row = Math.floor(i / best.cols), inRow = Math.min(best.cols, groups.length - row * best.cols);
      x.R = R; x.x = w / 2 + (i % best.cols - (inRow - 1) / 2) * Math.min(w / best.cols, R * 2.1); x.y = (tall - 40) / 2 + (row - (best.rows - 1) / 2) * R * 2.35;
      spiral(x.pods.length).forEach(([q, r], k) => { if (x.pods[k]) cells.push({p: x.pods[k], x: x.x + size * 1.732 * (q + r / 2), y: x.y + size * 1.5 * r, r: size}); });
    });
  }
  function paint(time) {
    pen.clearRect(0, 0, stage.clientWidth, stage.clientHeight);
    for (const x of groups) {
      path(x.x, x.y, x.R); pen.fillStyle = color.hull; pen.globalAlpha = x.waiting ? .35 : .75; pen.fill(); pen.globalAlpha = 1;
      pen.lineWidth = hover === x ? 4 : 2; pen.setLineDash(x.waiting ? [5, 6] : []); pen.strokeStyle = x.sev ? color[x.sev] : x.waiting ? color.soft : color.line; pen.stroke(); pen.setLineDash([]);
      pen.textAlign = "center"; pen.fillStyle = color.ink; pen.font = "600 15px Saira, sans-serif";
      const y = x.y + x.R + 17;
      pen.fillText(x.name.length > 30 ? x.name.slice(0, 29) + "…" : x.name, x.x, y); 
    }
    const beat = still ? .5 : (Math.sin(time / 420) + 1) / 2;
    for (const c of cells) {
      const p = c.p, loud = p.sev === "CRITICAL" || p.sev === "HIGH", dim = S.ns && p.ns !== S.ns;
      const tone = color[p.sev || p.tone];
      pen.globalAlpha = dim ? .13 : 1;
      if (loud && !dim) { path(c.x, c.y, c.r * (1.02 + beat * .22)); pen.globalAlpha = .34 * (1 - beat) + .1; pen.fillStyle = tone; pen.fill(); pen.globalAlpha = 1; }
      path(c.x, c.y, c.r * .86); pen.fillStyle = tone; pen.fill();
      if (hover === c) { pen.lineWidth = 3; pen.strokeStyle = color.ink; pen.stroke(); }
    }
    pen.globalAlpha = 1;
  }
  const moving = () => !still && cells.some(c => c.p.sev === "CRITICAL" || c.p.sev === "HIGH");
  function loop(time) { if (!alive) return; paint(time); timer = moving() && !document.hidden ? setTimeout(() => requestAnimationFrame(loop), 40) : 0; }
  const redraw = () => { if (!timer) requestAnimationFrame(loop); };
  function at(e) {
    const box = canvas.getBoundingClientRect(), x = e.clientX - box.left, y = e.clientY - box.top;
    const near = (o, r) => (o.x - x) ** 2 + (o.y - y) ** 2 < r * r;
    return cells.find(c => near(c, c.r * .9)) || groups.find(o => near(o, o.R * .95)) || null;
  }
  canvas.addEventListener("mousemove", e => {
    hover = at(e);
    if (hover && hover.p) tip(e, hover.p.name, [`${hover.p.ns}, ${hover.p.state}`, `Part of ${hover.p.owner}`, hover.p.sev ? `${WORDS[hover.p.sev]} issue` : "No issues"]);
    else if (hover && !hover.waiting) tip(e, hover.name, [`${hover.state}, ${plural(hover.pods.length, "Pod")}`, `${Math.round(hover.cpu * 100)}% of the CPU and ${Math.round(hover.memory * 100)}% of the memory requested`]);
    else if (hover) tip(e, hover.name, [`${plural(hover.pods.length, "Pod")} without a node`]); else tip();
    redraw();
  });
  canvas.addEventListener("mouseleave", () => { hover = null; tip(); redraw(); });
  canvas.addEventListener("click", e => { const x = at(e); tip(); if (x && x.p) location.hash = link(x.p.ref); else if (x && x.ref) location.hash = link(x.ref); });
  const watch = new ResizeObserver(() => { layout(); redraw(); });
  watch.observe(stage); document.addEventListener("visibilitychange", redraw);
  if (document.fonts) document.fonts.ready.then(redraw);
  return () => { alive = false; clearTimeout(timer); watch.disconnect(); document.removeEventListener("visibilitychange", redraw); };
}

// ------------------------------------------------------------------ issues
async function issues(fp) {
  const {findings} = await api("findings"), f = S.issues;
  if (fp && !S.open.has(fp) && S.jump !== fp) { S.open.add(fp); }
  const areas = [...new Set(findings.map(x => x.area))];
  const layers = S.state.layers || [];
  const fits = x => inScope(x.namespace) && (!f.layer || x.layer === f.layer) && (!f.level || x.severity === f.level) && (!f.area || x.area === f.area) && (!f.roots || !x.causedBy.length)
    && (!f.text || `${x.title} ${x.summary} ${x.kind} ${x.namespace} ${x.name} ${x.id}`.toLowerCase().includes(f.text.toLowerCase()));
  const rows = h("div"), count = h("p", {cls: "soft"});
  const fill = () => {
    const hits = findings.filter(x => x.fingerprint === fp || fits(x));
    count.textContent = `${hits.length} of ${plural(findings.length, "issue")}. Causes come first, then what they lead to.`;
    rows.replaceChildren(...(hits.length ? hits.map(x => issue(x)) : [h("p", {cls: "empty"}, findings.length ? "No issue fits these filters." : "No issues. The last scan found nothing to report.")]));
  };
  const set = (k, v) => { f[k] = v; render(); };
  fill();
  const top = head("Issues", null, h("input", {id: "f-text", type: "search", placeholder: "Filter issues", "aria-label": "Filter issues", value: f.text, oninput: e => { f.text = e.target.value; fill(); }}),
    choose("f-level", "Severity", [["", "All severities"], ...LEVELS.map(l => [l, `${WORDS[l]} (${findings.filter(x => x.severity === l).length})`])], f.level, v => set("level", v)),
    choose("f-layer", "Layer", [["", "All layers"], ...layers.map(l => [l.id, l.title])], f.layer || "", v => set("layer", v)),
    choose("f-area", "Area", [["", "All areas"], ...areas.map(a => [a, a])], f.area, v => set("area", v)),
    pick([["", "Everything"], ["1", "Only causes"]], f.roots ? "1" : "", v => set("roots", !!v), "Which issues"),
    h("span", {cls: "soft"}, "Report as"), ...["html", "markdown", "json"].map(x => h("a", {href: "/api/report?format=" + x, download: ""}, {html: "HTML", markdown: "Markdown", json: "JSON"}[x])));
  top.firstChild.append(count);
  return {node: [top, rows], after: () => { if (fp && S.jump !== fp) { S.jump = fp; document.querySelector(`[data-fp="${CSS.escape(fp)}"]`)?.scrollIntoView({block: "start"}); scrollBy(0, -76); } }};
}
function issue(f, alwaysOpen) {
  const box = h("article", {cls: "issue " + f.severity, "data-fp": f.fingerprint});
  const draw = () => {
    const open = alwaysOpen || S.open.has(f.fingerprint);
    box.classList.toggle("open", open);
    box.replaceChildren(h("button", {"aria-expanded": String(open), onclick: () => { S.open.has(f.fingerprint) ? S.open.delete(f.fingerprint) : S.open.add(f.fingerprint); draw(); }},
      sev(f.severity), h("span", {cls: "t"}, f.title), h("span", {cls: "when soft"}, f.firstSeen ? "for " + span(now() - f.firstSeen) : ""),
      h("span", {cls: "d"}, `${f.kind} ${f.namespace && f.kind !== "Namespace" ? f.namespace + "/" : ""}${f.name}: ${f.summary}`)), open ? guide(f) : "");
  };
  draw();
  return box;
}
function guide(f) {
  const chips = [f.ref ? h("a", {cls: "chip", href: link(f.ref)}, `Open ${f.kind} ${f.name}`) : null,
    ...(f.affectedRefs || []).filter(r => r !== f.ref).slice(0, 12).map(r => h("a", {cls: "chip", href: link(r)}, r.split("/").pop()))];
  return h("div", {cls: "body"},
    f.causedBy.length ? h("div", {cls: "notice"}, h("p", null, h("b", null, "Caused by another issue. Fix that one first: "), f.causedBy.map(x => [x.ref ? h("a", {href: link(x.ref)}, x.target) : x.target, ` (${x.id}) `]))) : null,
    h("p", null, f.explanation.what), chips.some(Boolean) ? h("div", {cls: "chips"}, chips) : null,
    h("div", {cls: "guide"},
      h("section", null, h("h3", null, "How to fix it"), list(f.fix, "ol"), h("h3", null, "Check that it is fixed"), f.verify.map(command)),
      h("section", null, f.evidence.length ? [h("h3", null, "Evidence from the cluster"), list(f.evidence)] : null,
        f.log.length ? [h("h3", null, "Last log lines"), h("pre", null, f.log.join("\n"))] : null),
      h("section", null, h("h3", null, "How it works"), h("p", null, f.explanation.how), h("h3", null, "Common causes"), list(f.explanation.commonCauses)),
      h("section", null, h("h3", null, "Check it yourself"), f.diagnose.map(command), h("h3", null, "Read more"), docs(f.docs), h("p", {cls: "soft"}, "Check ", h("a", {href: "#/learn/" + f.id}, f.id)))));
}

// ------------------------------------------------------------------ tables
const cellText = v => v && typeof v === "object" ? (v.time ? ago(v.time) : v.text ?? "") : String(v ?? "");
function cell(v) {
  if (v && typeof v === "object" && "share" in v) return [v.text, h("span", {cls: "bar " + (v.share > .9 ? "HIGH" : "ok")}, h("i", {style: {width: Math.min(100, v.share * 100) + "%"}}))];
  return cellText(v);
}
async function table(id) {
  const data = await api("table?id=" + encodeURIComponent(id));
  const t = S.table[id] ??= {text: "", bad: false, sort: id === "events" ? "age" : "sev", down: false, limit: 200};
  const spaced = data.rows.some(r => r.ns), cols = [["name", "Name"], ...(spaced ? [["ns", "Namespace"]] : []), ...data.columns.map((c, i) => [i, c]), ["age", id === "events" ? "Seen" : "Age"]];
  const rank = r => r.sev ? LEVELS.indexOf(r.sev) : 9;
  const value = (r, k) => k === "name" ? r.name : k === "ns" ? r.ns : k === "age" ? -stamp(r.created || 0) : k === "sev" ? rank(r) : r.cells[k] && typeof r.cells[k] === "object" ? r.cells[k].share ?? r.cells[k].time ?? "" : r.cells[k];
  const body = h("tbody"), heads = h("tr"), more = h("p"), count = h("p", {cls: "soft"});
  const fill = () => {
    const text = t.text.toLowerCase();
    const hits = data.rows.filter(r => (!r.ns || inScope(r.ns)) && (!t.bad || r.sev) && (!text || `${r.name} ${r.ns} ${r.cells.map(cellText).join(" ")}`.toLowerCase().includes(text)));
    hits.sort((a, b) => {
      const x = value(a, t.sort), y = value(b, t.sort), d = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, {numeric: true});
      return (t.down ? -d : d) || a.name.localeCompare(b.name);
    });
    heads.replaceChildren(...cols.map(([k, name]) => h("th", {"aria-sort": t.sort === k ? (t.down ? "descending" : "ascending") : null},
      h("button", {onclick: () => { t.down = t.sort === k && !t.down; t.sort = k; fill(); }}, name))));
    body.replaceChildren(...hits.slice(0, t.limit).map(r => h("tr", null, h("td", null, h("span", {title: r.sev ? plural(r.issues, "issue") : "No issues"}, hex(r.sev || r.tone)), h("a", {href: link(r.ref)}, r.name)),
      spaced ? h("td", null, r.ns) : null, r.cells.map(v => h("td", null, cell(v))), h("td", {title: r.created || ""}, r.created ? span(now() - stamp(r.created)) : ""))));
    const bad = data.rows.filter(r => r.sev).length;
    count.textContent = `${hits.length === data.rows.length ? plural(hits.length, "object") : `${hits.length} of ${plural(data.rows.length, "object")}`}, ${bad ? bad + " with issues" : "none with issues"}`;
    more.replaceChildren(hits.length > t.limit ? h("button", {onclick: () => { t.limit += 500; fill(); }}, `Show more of ${hits.length}`) : hits.length ? "" : h("span", {cls: "empty"}, data.rows.length ? "No object fits this filter." : `The cluster has no ${data.label}.`));
  };
  fill();
  const top = head(data.label, id.startsWith("cr:") ? id.slice(3) : null, h("input", {id: "t-text", type: "search", placeholder: "Filter this list", "aria-label": "Filter this list", value: t.text, oninput: e => { t.text = e.target.value; fill(); }}),
    pick([["", "All"], ["1", "With issues"]], t.bad ? "1" : "", v => { t.bad = !!v; render(); }, "Which objects"));
  top.firstChild.append(count);
  return {node: [top, data.error ? h("div", {cls: "notice HIGH"}, h("p", null, `superX could not read these objects: ${data.error}.`)) : null,
    data.metadataOnly ? h("div", {cls: "notice"}, h("p", null, "superX reads only names and labels here. The content stays in the cluster.")) : null,
    h("div", {cls: "scroll"}, h("table", null, h("thead", null, heads), body)), more]};
}

// ------------------------------------------------------------------ one object
async function object(ref) {
  const [o, {findings}] = await Promise.all([api("object?ref=" + encodeURIComponent(ref)), api("findings")]);
  const mine = o.findings.map(i => findings[i]).filter(Boolean);
  for (const f of mine) if (mine.length === 1 && !S.seen?.has(f.fingerprint)) { (S.seen ??= new Set()).add(f.fingerprint); S.open.add(f.fingerprint); }
  const title = h("div", {cls: "head"}, h("div", null, h("p", null, h("a", {href: "#/t/" + encodeURIComponent(o.resource)}, "All " + o.kind + " objects")),
    h("h1", null, o.name), h("p", {cls: "soft"}, `${o.kind}${o.ns ? " in " + o.ns : ""}, created ${ago(o.created)}${o.deleted ? ", being deleted" : ""}`)), h("div", null, sev(o.sev)));
  const left = [], right = [], way = o.hasPath ? await api("path?ref=" + encodeURIComponent(ref)).catch(() => null) : null;
  if (mine.length) left.push(h("section", null, h("h2", null, "Issues"), mine.map(f => issue(f))));
  if (o.containers.length) left.push(h("section", null, h("h3", null, "Containers"), o.containers.map(c => h("div", {cls: "box"},
    h("span", {cls: "sev"}, hex(c.ok ? "ok" : c.init && !mine.length ? "done" : "HIGH"), c.name), h("dl", null, h("dt", null, "State"), h("dd", null, c.state + (c.init ? " (init container)" : c.ready ? ", ready" : ", not ready")),
      h("dt", null, "Image"), h("dd", null, c.image), h("dt", null, "Restarts"), h("dd", null, c.restarts + (c.last ? `, last time ${c.last}` : "")),
      h("dt", null, "Resources"), h("dd", null, resources(c.resources)))))));
  if (o.kind === "Pod") left.push(logs(o));
  if (o.conditions.length) left.push(h("section", null, h("h3", null, "Conditions"), h("div", {cls: "scroll"}, h("table", null, h("tbody", null, o.conditions.map(c => h("tr", null, h("td", null, h("b", null, c.type)), h("td", null, String(c.status)),
    h("td", null, [c.reason, c.message].filter(Boolean).join(": ")), h("td", null, ago(c.lastTransitionTime)))))))));
  left.push(h("section", null, h("h3", null, "Events"), o.events.length ? h("div", {cls: "scroll"}, h("table", null, h("tbody", null, o.events.map(e => h("tr", null, h("td", null, hex(e.type === "Warning" ? "MEDIUM" : "ok"), e.reason),
    h("td", null, e.message), h("td", null, e.count > 1 ? e.count + " times" : ""), h("td", null, ago(e.time))))))) : h("p", {cls: "soft"}, "No events. Kubernetes keeps them for one hour.")));
  if (o.facts.length) right.push(h("section", null, h("h3", null, "Details"), h("dl", null, o.facts.map(([k, v]) => [h("dt", null, k), h("dd", null, cell(v))]))));
  const tags = Object.entries(o.labels);
  if (tags.length) right.push(h("section", null, h("h3", null, "Labels"), h("div", {cls: "chips"}, tags.map(([k, v]) => h("span", {cls: "chip"}, v ? `${k}=${v}` : k)))));
  right.push(...o.related.map(r => h("section", null, h("h3", null, r.relation), h("div", {cls: "chips"}, r.items.map(x => h("a", {cls: "chip", href: link(x.ref)}, hex(x.sev), `${x.kind} ${x.name}`)),
    r.total > r.items.length ? h("span", {cls: "chip"}, `and ${r.total - r.items.length} more`) : null))));
  right.push(h("section", null, h("h3", null, "YAML"), o.note ? h("p", {cls: "soft"}, o.note) : null, h("pre", null, o.yaml.split("\n").map(line => {
    const m = /^(\s*(?:- )?)([\w./-]+)(:.*)$/.exec(line); return m ? [m[1], h("span", {cls: "k"}, m[2]), m[3] + "\n"] : line + "\n"; }))));
  const flow = way ? pathMap(way) : null;
  return {after: flow?.after, node: [title, flow ? h("section", {cls: "net"}, h("h2", null, "Way of the traffic"), flow.node) : null, h("div", {cls: "cols"}, h("div", null, left), h("div", null, right))]};
}
const resources = r => ["requests", "limits"].filter(k => r[k]).map(k => `${k} ${Object.entries(r[k]).map(([n, v]) => `${n} ${v}`).join(", ")}`).join("; ") || "nothing set";
function logs(o) {
  if (S.logs && S.logs.ref === o.ref) return S.logs.node;  // keep the open log when a new scan arrives
  const out = h("pre", {tabindex: "0"}, "Choose a container and load its log."), names = o.containers.map(c => c.name);
  const which = choose("log-box", "Container", names.map(n => [n, n]), names.at(-1), () => read(false));
  const read = async previous => {
    out.textContent = "Loading";
    try {
      const a = await api(`log?ns=${encodeURIComponent(o.ns)}&pod=${encodeURIComponent(o.name)}&container=${encodeURIComponent(which.value)}&previous=${previous ? 1 : 0}`);
      out.textContent = a.lines.length ? a.lines.join("\n") : a.error || "The log is empty."; out.scrollTop = out.scrollHeight;
    } catch (e) { out.textContent = e.message; }
  };
  const node = h("section", {id: "log"}, h("h3", null, "Log"), h("div", {cls: "tools"}, which, h("button", {onclick: () => read(false)}, "Load current log"), h("button", {onclick: () => read(true)}, "Load log before the last restart")),
    h("p", {cls: "soft"}, "The last 200 lines. Passwords and tokens are masked."), out);
  S.logs = {ref: o.ref, node};
  return node;
}

// ------------------------------------------------------------------ map
async function map(ns) {
  const all = S.state.namespaces, busy = S.state.namespaces.find(n => n !== "kube-system" && !n.startsWith("kube-")) || "default";
  const {findings} = ns || S.ns ? {findings: []} : await api("findings");
  ns = ns || S.ns || findings.map(f => f.namespace).find(n => n && all.includes(n) && n !== "kube-system") || busy;
  const m = await api("map?ns=" + encodeURIComponent(ns)), titles = {entry: "Entry", service: "Service", workload: "Workload", storage: "Storage"};
  const wires = g("svg", {"aria-hidden": "true"}), cards = {};
  const card = x => cards[x.ref] = h("a", {cls: "card " + (x.sev || "ok"), href: link(x.ref), onmouseenter: () => light(x.ref), onmouseleave: () => light(), onfocus: () => light(x.ref), onblur: () => light()},
    h("b", null, x.name), h("small", null, x.kind + (x.text ? ", " + x.text : "")),
    x.pods ? h("div", {cls: "cells"}, x.pods.slice(0, 80).map(p => h("i", {cls: "hex " + (p.sev || p.tone), title: `${p.name}: ${p.state}`})), x.pods.length ? null : h("small", null, "no Pods")) : null);
  const light = ref => {
    const on = new Set([ref]);
    for (const p of wires.children) { const hit = ref && (p.dataset.a === ref || p.dataset.b === ref); p.classList.toggle("on", !!hit); if (hit) { on.add(p.dataset.a); on.add(p.dataset.b); } }
    for (const [r, node] of Object.entries(cards)) node.classList.toggle("on", !!ref && on.has(r));
  };
  const plan = h("div", {id: "map"}, wires, Object.entries(titles).map(([k, t]) => h("section", null, h("h2", null, t), m.columns[k].length ? m.columns[k].map(card) : h("p", {cls: "soft"}, "None"))));
  const draw = () => {
    const base = plan.getBoundingClientRect();
    wires.replaceChildren(...m.edges.map(([a, b]) => {
      const p = cards[a].getBoundingClientRect(), q = cards[b].getBoundingClientRect(), x1 = p.right - base.left, y1 = p.top + p.height / 2 - base.top, x2 = q.left - base.left, y2 = q.top + q.height / 2 - base.top, mid = (x1 + x2) / 2;
      return g("path", {d: `M${x1} ${y1}C${mid} ${y1} ${mid} ${y2} ${x2} ${y2}`, "data-a": a, "data-b": b});
    }));
  };
  return {node: [head("Traffic map", "How requests reach the workloads of a namespace, and where they store data. Each hexagon is a Pod. Select an entry or a Service to see its ports and endpoints.",
    choose("m-ns", "Namespace", all.map(n => [n, n]), ns, v => { location.hash = "#/map/" + encodeURIComponent(v); })), h("div", {cls: "scroll"}, plan)], after: () => { draw(); const w = new ResizeObserver(draw); w.observe(plan); stopFleet = () => w.disconnect(); }};
}

// ------------------------------------------------------------------ traffic paths
async function paths(ref) {
  if (ref) { location.replace("#/o/" + encodeURIComponent(ref)); return {node: []}; }
  const {rows, platform} = await api("paths"), t = S.table.net ??= {text: "", all: false};
  const box = h("div"), count = h("p", {cls: "soft"});
  const fill = () => {
    const hits = rows.filter(r => inScope(r.ns) && (t.all || r.outside) && `${r.kind} ${r.ns} ${r.name} ${r.what} ${r.address}`.toLowerCase().includes(t.text.toLowerCase()));
    const closed = hits.filter(r => r.state === "bad").length;
    count.textContent = `${plural(hits.length, "path")}, ${closed ? closed + " closed" : "none closed"}. Select one to see every step, port and endpoint.`;
    box.replaceChildren(...(hits.length ? hits.slice(0, 400).map(r => h("a", {cls: "line way", href: link(r.ref)}, hex(TONE[r.state]), h("span", {cls: "t"}, `${r.kind} ${r.name}`), h("span", {cls: "when"}, r.ns),
      h("span", {cls: "d"}, [r.what, r.address ? "from " + r.address : ""].filter(Boolean).join(", ")), h("span", {cls: "d " + r.state}, r.first || r.verdict)))
      : [h("p", {cls: "empty"}, t.all ? "No path fits." : "Nothing leads into the cluster from outside. Choose \"Every Service\" to see the paths inside the cluster.")]));
  };
  fill();
  const top = head("Traffic paths", null, h("input", {id: "n-text", type: "search", placeholder: "Filter by name, host or port", "aria-label": "Filter paths", value: t.text, oninput: e => { t.text = e.target.value; fill(); }}),
    pick([["", "Into the cluster"], ["1", "Every Service"]], t.all ? "1" : "", v => { t.all = !!v; render(); }, "Which paths"));
  top.firstChild.append(count);
  return {node: [top, h("dl", {cls: "parts"}, h("dt", null, "Platform"), h("dd", null, platform.name), Object.entries(platform.parts).map(([k, v]) => [h("dt", null, k), h("dd", null, v.join(", "))])), box]};
}
const TONE = {ok: "ok", warn: "MEDIUM", bad: "CRITICAL"};
function pathMap(data) {
  const cards = {}, wires = g("svg", {"aria-hidden": "true"}), tags = h("div", {cls: "tags"}), side = h("div", {cls: "side"});
  const near = (start, from, to) => { const seen = new Set([start]), todo = [start]; while (todo.length) { const at = todo.pop(); for (const e of data.edges) if (e[from] === at && !seen.has(e[to])) { seen.add(e[to]); todo.push(e[to]); } } return seen; };
  let chosen = null;
  const light = id => {
    const on = id ? new Set([...near(id, "from", "to"), ...near(id, "to", "from")]) : null;
    for (const [i, c] of Object.entries(cards)) c.classList.toggle("off", !!on && !on.has(i));
    for (const e of [...wires.children, ...tags.children]) e.classList.toggle("off", !!on && !(on.has(e.dataset.a) && on.has(e.dataset.b)));
  };
  const about = n => {
    chosen = n.id;
    for (const [i, c] of Object.entries(cards)) c.setAttribute("aria-pressed", String(i === n.id));
    const doors = (key, other, word) => data.edges.filter(e => e[key] === n.id).map(e => h("li", {cls: e.state}, `${word} ${data.nodes.find(x => x.id === e[other]).title}${e.label ? ": " + e.label : ""}${e.note ? ". " + e.note : ""}`));
    side.replaceChildren(h("div", null, h("h3", null, `${n.kind} ${n.title}`), n.note ? h("p", {cls: n.state}, n.note) : null, h("dl", null, n.facts.map(([k, v]) => [h("dt", null, k), h("dd", null, v)])),
      h("ul", null, doors("to", "from", "From"), doors("from", "to", "To")), n.ref && !(n.focus && n.ref === data.ref) ? h("p", null, h("a", {cls: "chip", href: link(n.ref)}, hex(n.sev), `Open ${n.kind} ${n.ref.split("/").pop()}`)) : null));
  };
  // long names break after a dot, slash or dash and not in the middle of a word
  const soft = name => name.split(/(?<=[./-])/).flatMap(part => [part, h("wbr")]);
  const card = n => cards[n.id] = h("button", {cls: `stop ${n.state}${n.focus ? " focus" : ""}`, "aria-pressed": "false", onclick: () => about(n), onmouseenter: () => light(n.id), onmouseleave: () => light(), onfocus: () => light(n.id), onblur: () => light()},
    h("small", null, n.kind), h("b", null, soft(n.title)), n.facts.filter(([k]) => ["Ports", "Address", "Listens on", "Host", "Class", "Controller", "Node", "For example", "Name", "Ingress", "Ready"].includes(k)).slice(0, 3).map(([k, v]) => h("small", null, k === "Address" || k === "Ports" || k === "Listens on" ? h("code", null, v) : `${k} ${v}`)),
    n.note ? h("small", {cls: "why"}, n.note) : null);
  const plan = h("div", {cls: "path"}, wires, data.columns.map((name, i) => h("section", null, h("h3", null, name), h("div", {cls: "stack"}, data.nodes.filter(n => n.column === i).map(card)))), tags);
  const draw = () => {
    const base = plan.getBoundingClientRect(), lines = [], labels = [], used = [];
    for (const e of data.edges) {
      const p = cards[e.from].getBoundingClientRect(), q = cards[e.to].getBoundingClientRect(), same = Math.abs(p.left - q.left) < 5;
      const x1 = p.right - base.left, y1 = p.top + p.height / 2 - base.top, x2 = (same ? q.right : q.left) - base.left, y2 = q.top + q.height / 2 - base.top, bend = same ? x1 + 46 : (x1 + x2) / 2;
      const d = `M${x1} ${y1}C${bend} ${y1} ${bend} ${y2} ${x2} ${y2}`, mark = {"data-a": e.from, "data-b": e.to};
      lines.push(g("path", {d, cls: "wire " + e.state, ...mark}));
      if (e.live) lines.push(g("path", {d, cls: "flow", ...mark}));
      if (e.state === "bad") { const x = (x1 + x2) / 2, y = (y1 + y2) / 2; lines.push(g("path", {d: `M${x - 7} ${y - 7}l14 14M${x + 7} ${y - 7}l-14 14`, cls: "cut", ...mark})); }
      if (e.label) {
        // Labels sit near the target, where lines have already separated. Two labels never cover each other.
        // If many lines meet at the target, the label moves to the start of its own line.
        const start = data.edges.filter(o => o.to === e.to).length > 1 && data.edges.filter(o => o.from === e.from).length === 1;
        const x = start ? x1 + 8 : x2 - 8;
        let y = (start ? y1 : y2) - 12;
        while (used.some(u => Math.abs(u[0] - x) < 60 && Math.abs(u[1] - y) < 17)) y += 17;
        used.push([x, y]);
        labels.push(h("span", {cls: `tag ${e.state}${start ? " start" : ""}`, title: e.note || e.label, style: {left: x + "px", top: y + "px"}, ...mark}, e.label));
      }
    }
    wires.replaceChildren(...lines); tags.replaceChildren(...labels);
  };
  const first = data.nodes.find(n => n.state === "bad" && n.note) || data.nodes.find(n => n.focus);
  const node = [h("div", {cls: "verdict " + data.state}, h("p", null, h("b", null, data.verdict)), data.breaks.length ? h("ul", null, data.breaks.map(b => h("li", null, b))) : null),
    h("div", {cls: "scroll"}, plan), side, h("div", {cls: "guide"}, h("section", null, h("h3", null, "What happens to a request"), h("ol", null, data.steps.map(([a, b]) => h("li", null, h("b", null, a + ": "), b)))),
      data.tests.length ? h("section", null, h("h3", null, "Test it yourself"), data.tests.map(command)) : null)];
  if (first) about(first);
  return {node, after: () => { draw(); const watch = new ResizeObserver(draw); watch.observe(plan); stopFleet = () => watch.disconnect(); if (document.fonts) document.fonts.ready.then(draw); }};
}

// ------------------------------------------------------------------ history
function columns(past, height, width) {  // severity counts over time, one column for each interval
  const n = width > 600 ? 96 : 48, left = 34, bottom = 22, plot = height - bottom, step = (width - left) / n, length = (past.until - past.since) / n;
  const bins = Array.from({length: n}, () => []);
  for (const s of past.scans) bins[Math.max(0, Math.min(n - 1, Math.floor((s.ts - past.since) / length)))].push(s);
  const sum = s => LEVELS.slice(0, 4).reduce((a, l) => a + (s[l.toLowerCase()] || 0), 0);
  const worst = bins.map(b => b.filter(s => s.ok).reduce((a, s) => !a || sum(s) > sum(a) ? s : a, null)), lost = bins.map(b => b.find(s => !s.ok));
  const top = Math.max(4, ...worst.map(s => s ? sum(s) : 0)), y = v => plot - v / top * (plot - 8);
  const svg = g("svg", {viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": "Number of issues over time, by severity"});
  for (const v of [0, Math.round(top / 2), top]) svg.append(g("line", {cls: "grid", x1: left, x2: width, y1: y(v), y2: y(v)}), g("text", {x: left - 8, y: y(v) + 4, "text-anchor": "end"}, v));
  worst.forEach((s, i) => {
    const bad = lost[i];
    if (!s && !bad) return;
    const x = left + i * step + 1;
    let at = 0;
    if (bad) svg.append(g("rect", {x, width: step - 2, y: 0, height: plot, fill: "var(--CRITICAL)", opacity: .28}), g("rect", {x, width: step - 2, y: 0, height: 4, fill: "var(--CRITICAL)"}));
    if (s) for (const l of LEVELS.slice(0, 4)) { const v = s[l.toLowerCase()]; if (v) { svg.append(g("rect", {x, width: step - 2, y: y(at + v), height: Math.max(1, y(at) - y(at + v) - 1), fill: `var(--${l})`})); at += v; } }
    const lines = [...(bad ? ["The cluster did not answer: " + bad.error] : []), ...(s ? [...LEVELS.slice(0, 4).map(l => `${WORDS[l]}: ${s[l.toLowerCase()]}`), `Score: ${s.score}`] : [])];
    svg.append(g("rect", {cls: "hit", x: x - 1, width: step, y: 0, height: plot, onmousemove: e => tip(e, clock((s || bad).ts), lines), onmouseleave: () => tip(), onclick: () => s && oldScan(s.id)}));
  });
  svg.append(g("text", {x: left, y: height - 4}, clock(past.since)), g("text", {x: width, y: height - 4, "text-anchor": "end"}, "now"));
  return h("div", {cls: "chart"}, svg, h("div", {cls: "key"}, LEVELS.slice(0, 4).map(l => h("span", null, hex(l), WORDS[l])), lost.some(Boolean) ? h("span", null, h("i", {cls: "gap"}), "Cluster did not answer") : null));
}
function curve(past, read, label, fixed) {
  const width = 520, height = 150, left = 34, plot = height - 22, good = past.scans.filter(s => s.ok), x = t => left + (t - past.since) / (past.until - past.since) * (width - left);
  if (!good.length) return h("p", {cls: "soft"}, "No scans yet.");
  const values = good.map(read), top = fixed || Math.max(4, ...values) * 1.1, y = v => plot - v / top * (plot - 8), nice = v => Math.round(v);
  let d = "", before = null;
  for (const s of past.scans) { if (s.ok) d += `${before && before.ok ? "L" : "M"}${x(s.ts).toFixed(1)} ${y(read(s)).toFixed(1)}`; before = s; }
  const dot = g("circle", {r: 5, fill: "var(--lilac)", stroke: "var(--deep)", "stroke-width": 2, visibility: "hidden"}), last = good.at(-1);
  const svg = g("svg", {viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": `${label} over time, now ${read(last)}`}, [0, top / 2, top].map(v => [g("line", {cls: "grid", x1: left, x2: width, y1: y(v), y2: y(v)}), g("text", {x: left - 8, y: y(v) + 4, "text-anchor": "end"}, nice(v))]),
    g("path", {d, fill: "none", stroke: "var(--lilac)", "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round"}), good.length === 1 ? g("circle", {cx: x(last.ts), cy: y(read(last)), r: 4, fill: "var(--lilac)"}) : null, dot,
    g("rect", {cls: "hit", x: left, y: 0, width: width - left, height: plot, onmousemove: e => {
      const box = svg.getBoundingClientRect(), t = past.since + ((e.clientX - box.left) / box.width * width - left) / (width - left) * (past.until - past.since), s = good.reduce((a, b) => Math.abs(b.ts - t) < Math.abs(a.ts - t) ? b : a);
      dot.setAttribute("cx", x(s.ts)); dot.setAttribute("cy", y(read(s))); dot.setAttribute("visibility", "visible"); tip(e, clock(s.ts), [`${label}: ${read(s)}`]); }, onmouseleave: () => { dot.setAttribute("visibility", "hidden"); tip(); }}));
  return h("div", {cls: "chart"}, svg);
}
async function history() {
  const past = await api("history?range=" + S.range), life = past.issues.filter(i => inScope(i.namespace)).sort((a, b) => !!a.resolved - !!b.resolved || LEVELS.indexOf(a.severity) - LEVELS.indexOf(b.severity) || b.first_seen - a.first_seen);
  const share = t => Math.max(0, Math.min(100, (t - past.since) / (past.until - past.since) * 100)), part = life.slice(0, S.allLife ? 400 : 40);
  const failed = past.scans.filter(s => !s.ok).length, solved = life.filter(i => i.resolved).length;
  return {node: [head("History", `${plural(past.scans.length, "scan")} shown, ${plural(solved, "issue")} solved, ${life.length - solved} still open${failed ? `, no answer from the cluster ${plural(failed, "time")}` : ""}.`,
    pick([["1h", "1 hour"], ["6h", "6 hours"], ["24h", "24 hours"], ["7d", "7 days"], ["30d", "30 days"]], S.range, v => { S.range = v; save("range", v); render(); }, "Time range")),
    h("h2", null, "Issues"), h("p", {cls: "soft"}, "Select a column to see the issues of that moment."), columns(past, 220, 1100),
    h("div", {cls: "duo even"}, h("section", null, h("h2", null, "Health score"), curve(past, s => s.score, "Score", 100)), h("section", null, h("h2", null, "Pods"), curve(past, s => s.objects.pods || 0, "Pods"))),
    h("h2", null, "Life of each issue"), h("p", {cls: "soft"}, "A bar starts when the issue was first seen and ends when it was solved. A pointed end means that it is still open."),
    life.length ? h("div", {cls: "gantt"}, part.map(i => [h("a", {href: i.resolved ? "#/learn/" + i.check_id : "#/issues/" + i.fingerprint, title: i.summary}, i.target),
      h("div", {cls: "track", onmousemove: e => tip(e, i.target, [i.summary, `${WORDS[i.severity]}, first seen ${clock(i.first_seen)}`, i.resolved ? `Solved ${clock(i.resolved)} after ${span(i.resolved - i.first_seen)}` : `Open for ${span(now() - i.first_seen)}`]), onmouseleave: () => tip()},
        h("i", {cls: i.severity + (i.resolved ? "" : " on"), style: {left: share(i.first_seen) + "%", right: 100 - share(i.resolved || past.until) + "%"}}))]), h("span"), h("div", {cls: "axis"}, h("span", null, clock(past.since)), h("span", null, "now"))) : h("p", {cls: "empty"}, "No issues in this time."),
    life.length > part.length ? h("button", {onclick: () => { S.allLife = true; render(); }}, `Show all ${life.length}`) : null,
    h("details", null, h("summary", null, "Scans as a table"), h("div", {cls: "scroll"}, h("table", null, h("thead", null, h("tr", null, ["Time", "Score", ...LEVELS.map(l => WORDS[l]), "Pods"].map(t => h("th", null, t)))),
      h("tbody", null, [...past.scans].reverse().slice(0, 100).map(s => h("tr", null, h("td", null, s.ok ? h("button", {cls: "link", onclick: () => oldScan(s.id)}, clock(s.ts)) : clock(s.ts)), s.ok ? [h("td", null, s.score), LEVELS.map(l => h("td", null, s[l.toLowerCase()])), h("td", null, s.objects.pods)] : h("td", {colspan: 7}, s.error)))))))]};
}
async function oldScan(id) {
  tip();
  const box = $("dialog");
  try {
    const old = await api("history/scan?id=" + id);
    box.replaceChildren(h("div", {cls: "head"}, h("div", null, h("h1", null, clock(old.ts)), h("p", {cls: "soft"}, `Score ${old.score}, ${plural(old.findings.length, "issue")}`)), h("button", {onclick: () => box.close()}, "Close")),
      ...old.findings.map((f, i) => issue({...f, fingerprint: `old-${id}-${i}`, causedBy: f.causedBy || [], affectedRefs: []})));
  } catch (e) { box.replaceChildren(h("p", null, e.message), h("button", {onclick: () => box.close()}, "Close")); }
  box.showModal(); box.scrollTop = 0;
}

// ------------------------------------------------------------------ check guide
async function learn(id) {
  S.checks ??= await api("checks");
  const {areas, checks} = S.checks, one = checks.find(c => c.id === id), blank = t => t.replace(/\{(ns|name|kind|pod|container|node)\}/g, (_, k) => `<${k === "ns" ? "namespace" : k}>`);
  if (one) return {node: [h("p", null, h("a", {href: "#/learn"}, "All checks")), head(one.title, one.id, sev(one.severity)), h("p", null, one.what), h("h3", null, "How it works"), h("p", null, one.how), h("h3", null, "Common causes"), list(one.causes),
    h("h3", null, "Check it yourself"), one.diagnose.map(c => command(blank(c))), one.fix.length ? [h("h3", null, "How to fix it"), list(one.fix.map(blank), "ol")] : null, h("h3", null, "Check that it is fixed"), one.verify.map(c => command(blank(c))), h("h3", null, "Read more"), docs(one.docs)]};
  return {node: [head("Check guide", `${checks.length} checks. Each page explains what the problem means, which components are involved and how to repair it.`),
    Object.entries(areas).map(([a, name]) => h("section", null, h("h3", null, name), checks.filter(c => c.area === a).map(c => h("a", {cls: "line", href: "#/learn/" + c.id}, hex(c.severity), h("span", {cls: "t"}, c.title), h("span", {cls: "when"}, c.id)))))]};
}

// ------------------------------------------------------------------ router
function route() { const [, page, ...rest] = location.hash.split("/"); return [page || (S.state?.bundle ? "start" : "overview"), decodeURIComponent(rest.join("/"))]; }
const PAGES = {start, grep, files, file, overview, issues, history, map, net: paths, t: table, o: object, learn};
async function render(fresh) {
  const ticket = ++shown, [page, arg] = route(), s = S.state;
  if (!s) return;
  let view;
  if (!s.ready) view = {node: [h("h1", null, s.error ? "The cluster cannot be reached" : "First scan is running"), s.error ? [h("p", null, s.error.message), h("p", null, rich(s.error.hint || ""))] : h("p", {cls: "soft"}, "This page opens by itself when the scan is finished.")]};
  else try { view = await (PAGES[page] || overview)(arg); } catch (e) { view = {node: [h("h1", null, "This page cannot be shown"), h("p", null, e.message), h("p", null, h("a", {href: "#/overview"}, "Go to the overview"))]}; }
  if (ticket !== shown) return;  // the person has already opened another page
  const focus = document.activeElement, keep = focus && main.contains(focus) && focus.id ? [focus.id, focus.selectionStart] : null, y = scrollY;
  if (stopFleet) { stopFleet(); stopFleet = null; }
  tip();
  main.replaceChildren(...(s.ready && s.error ? [h("div", {cls: "notice CRITICAL"}, h("p", null, h("b", null, s.error.message)), h("p", null, rich(s.error.hint || "")), h("p", {cls: "soft"}, `You see the last good scan, from ${ago(s.cluster.collected)}.`))] : []), ...[view.node].flat(3).filter(Boolean));
  if (fresh) { scrollTo(0, 0); main.focus({preventScroll: true}); } else scrollTo(0, y);
  if (keep) { const again = $(keep[0]); if (again) { again.focus({preventScroll: true}); if (keep[1] !== null && again.setSelectionRange) try { again.setSelectionRange(keep[1], keep[1]); } catch { /* not a text field */ } } }
  menus();
  document.title = `${main.querySelector("h1")?.textContent || "Overview"} - superX`;
  if (view.after) view.after();
}
let timer = 0;
async function poll(now) {
  clearTimeout(timer);
  try {
    const s = await api("state"), was = S.state;
    S.skew = s.now - Date.now() / 1000; S.state = s;
    if (S.cluster !== s.id) { S.cluster = s.id; save("cluster", s.id); }
    frame(); clusters();
    if (now || s.scanId !== scanId || !was || !!was.error !== !!s.error) { scanId = s.scanId; if (s.ready) namespaces(); if (!$("dialog").open) render(!!now); }
  } catch (e) { $("where").replaceChildren(h("b", null, "superX does not answer"), h("span", {cls: "bad"}, "Is `superx serve` still running?")); }
  timer = setTimeout(poll, S.state && S.state.scanning ? 1000 : 4000);
}
addEventListener("hashchange", () => { S.jump = null; $("nav").classList.remove("open"); $("menu").setAttribute("aria-expanded", "false"); $("results").hidden = true; if (S.quiet) S.quiet = false; else render(true); });
$("menu").addEventListener("click", () => $("menu").setAttribute("aria-expanded", String($("nav").classList.toggle("open"))));
main.addEventListener("click", () => $("nav").classList.remove("open"));
$("cluster").addEventListener("change", e => { const [page] = route(); go(e.target.value, ["o", "file"].includes(page) || page === "t" ? "#/overview" : page === "issues" ? "#/issues" : location.hash || "#/"); });
$("ns").addEventListener("change", e => { S.ns = e.target.value; save("ns", S.ns); render(); });
$("scan").addEventListener("click", async () => { $("scan").disabled = true; $("scan").textContent = "Scanning"; await api("scan", {method: "POST", headers: {"X-SuperX": "1"}}).catch(() => {}); });
let typing = 0;
$("search").addEventListener("input", e => {
  clearTimeout(typing);
  const q = e.target.value.trim();
  if (!q) { $("results").hidden = true; return; }
  typing = setTimeout(async () => {
    const {results} = await api("search?q=" + encodeURIComponent(q)).catch(() => ({results: []}));
    if ($("search").value.trim() !== q) return;
    $("results").replaceChildren(...(results.length ? results.map(r => h("a", {href: link(r.ref)}, hex(r.sev), h("span", null, r.name), h("span", {cls: "soft"}, r.kind + (r.ns ? " in " + r.ns : "")))) : [h("p", {cls: "soft"}, "Nothing found.")]));
    $("results").hidden = false;
  }, 160);
});
$("search").addEventListener("keydown", e => { if (e.key === "Enter") $("results").querySelector("a")?.click(); if (e.key === "Escape") $("results").hidden = true; });
addEventListener("keydown", e => { if (e.key === "/" && !/INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName)) { e.preventDefault(); $("search").focus(); } if (e.key === "Escape") $("nav").classList.remove("open"); });
addEventListener("click", e => { if (!$("find").contains(e.target)) $("results").hidden = true; });
poll();
