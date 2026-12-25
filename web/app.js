"use strict";
// Everything shown here can contain attacker text, so nodes are built with textContent only.
const $ = id => document.getElementById(id);
const token = location.hash.slice(1) || sessionStorage.getItem("aegis") || "";
sessionStorage.setItem("aegis", token);
history.replaceState(null, "", location.pathname);
let S = null, plan = {nodes: []}, openPanels = new Set();

function el(tag, cls, text, ...kids) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  e.append(...kids.filter(Boolean));
  return e;
}
function btn(text, fn, cls, title) {
  const b = el("button", cls, text);
  b.type = "button";
  if (title) b.title = title;
  b.onclick = async () => { b.disabled = true; try { await fn(); } catch (e) { toast(e.message); } finally { b.disabled = false; } };
  return b;
}
let tt;
function toast(t) { $("toast").textContent = t; $("toast").hidden = false; clearTimeout(tt); tt = setTimeout(() => $("toast").hidden = true, 6000); }
async function api(path, body) {
  const r = await fetch("/api/" + path, {method: body ? "POST" : "GET", headers: {"X-Aegis-Token": token, "Content-Type": "application/json"}, body: body && JSON.stringify(body)});
  const j = await r.json();
  if (!r.ok) throw new Error(j.error || r.statusText);
  if (j.tree) drawTree(j.tree);
  if (j.session) drawState(j.session);
  return j;
}

function drawState(s) {
  S = s;
  $("state").textContent = s.tainted ? "TAINTED: network off" : "CLEAN";
  $("state").className = "chip big " + (s.tainted ? "bad" : "good");
  $("state").title = s.tainted ? "Confidential data was read: " + s.reason : "No confidential data has been read";
  $("integrity").textContent = s.sources.length ? "Outside content read" : "";
  $("integrity").hidden = !s.sources.length;
  $("integrity").className = "chip warn";
  $("integrity").title = "Every action needs approval. Read: " + s.sources.join(", ");
  $("ws").textContent = s.workspace;
}
const BAD = new Set(["TAINTED", "NET_BLOCKED", "DENIED", "CONFIDENTIAL"]), GOOD = new Set(["PUBLIC", "PDF_MASKED", "CODE_SKIPPED"]);
const NAMES = {BLOCKS: "protected code", UNTRUSTED: "outside", TAINTED: "derived from secret"};
const chip = (b, n) => el("span", "chip " + (BAD.has(b) ? "bad" : GOOD.has(b) ? "good" : "warn"), n || b);

function drawTree(items) {
  const ul = $("tree");
  ul.replaceChildren(...items.map(f => {
    const li = el("li"); li.style.setProperty("--d", f.path.split("/").length - 1);
    const name = btn(f.path.split("/").pop() + (f.dir ? "/" : ""), async () => {
      if (f.dir) return;
      const r = await api("file?path=" + encodeURIComponent(f.path));
      $("vname").textContent = f.path; $("vtext").textContent = r.text; $("viewer").hidden = false;
    }, "name");
    const sel = el("select"); sel.setAttribute("aria-label", "Label for " + f.path);
    const has = b => f.badges.includes(b);
    for (const [v, t] of [["", "label"], ["CONFIDENTIAL", "Confidential: reading it cuts the network"], ["MASK_PDF", "Mask personal data"], ["NO_NETWORK", "No network once read"], ["none", "Remove label"],
      [has("UNTRUSTED") ? "trust" : "untrust", has("UNTRUSTED") ? "Mark as trusted" : "Mark as outside content"], ...(has("TAINTED") ? [["release", "Release: safe to share"]] : [])]) {
      const o = el("option", "", t); o.value = v; sel.append(o);
    }
    sel.onchange = async () => {
      const v = sel.value; sel.value = "";
      try {
        if (v === "release") { if (confirm("This file was written by a session that had read confidential data. Release it so it can be sent over the network?")) await api("release", {path: f.path}); }
        else if (v === "trust" || v === "untrust") await api("untrusted", {path: f.path, on: v === "untrust"});
        else await api("label", {path: f.path, level: v === "none" ? null : v});
      } catch (e) { toast(e.message); }
    };
    li.append(el("div", "f", null, name, sel));
    if (f.badges.length) li.append(el("div", "", null, ...f.badges.map(b => chip(b, NAMES[b]))));
    return li;
  }));
}

function addLog(e) { const l = $("log"), end = l.scrollHeight - l.scrollTop - l.clientHeight < 80; l.append(e); while (l.children.length > 400) l.firstChild.remove(); if (end) l.scrollTop = l.scrollHeight; }
const SHOW = {TAINT_FLIP: "red", NET_BLOCKED: "red", FILE_DENIED: "red", EDIT_REFUSED: "red", INJECTION_SUSPECT: "red", VIEW_SERVED: "green", PDF_MASKED: "green", CODE_BLOCK_SKIPPED: "green",
  UNTRUSTED_READ: "", ROLLBACK: "", FILE_TAGGED: "", USER_RELEASE: "", DRY_RUN_COMMIT: "", NET_ALLOWED: ""};
function describe(e) {
  const d = {...e.data}; delete d.session;
  if (d.detail) return (d.dry_run ? "preview, " : "") + (d.process ? d.process + ": " : "") + d.detail;
  return Object.entries(d).map(([k, v]) => k + "=" + (typeof v === "object" ? JSON.stringify(v) : v)).join("  ");
}
function onEvent(e) {
  if (e.type in SHOW) addLog(el("p", "ev " + SHOW[e.type], null, el("b", "", e.type + " "), document.createTextNode(describe(e))));
  auditRow(e);
  if (["TAINT_FLIP", "UNTRUSTED_READ", "FILE_WRITTEN", "DRY_RUN_COMMIT", "SHELL"].includes(e.type)) refresh();
}
function auditRow(e) {
  const t = $("arows"), tr = el("tr", "", null, el("td", "", e.seq), el("td", "", e.ts ? new Date(e.ts * 1000).toLocaleTimeString() : ""), el("td", "", e.type), el("td", "", describe(e)), el("td", "dim", (e.hash || "").slice(0, 12)));
  t.prepend(tr); while (t.children.length > 300) t.lastChild.remove();
}
let rt;
function refresh() { clearTimeout(rt); rt = setTimeout(async () => { try { const s = await api("state"); drawState(s.session); drawTree(s.tree); } catch {} }, 250); }

function diffPre(t) {
  const p = el("pre");
  for (const l of t.split("\n")) p.append(el("span", l[0] === "+" ? "add" : l[0] === "-" ? "del" : "", l + "\n"));
  return p;
}
function fold(key, title, body, open) {
  const d = el("details", "", null, el("summary", "", title), body);
  d.open = openPanels.has(key) || (open && !openPanels.has("!" + key));
  d.ontoggle = () => { openPanels.delete(d.open ? "!" + key : key); openPanels.add(d.open ? key : "!" + key); drawEdges(); };
  return d;
}
const STATUS = {waiting: "waiting", running: "running", pending: "needs your decision", done: "done", pruned: "not run", blocked: "refused"};
function nodeCard(n) {
  const c = el("article", "node " + n.status); c.id = "n" + n.id;
  c.append(el("div", "head", null, el("b", "", n.id + ". " + n.why), el("span", "st", STATUS[n.status])));
  c.append(el("code", "", n.tool === "run_shell" ? "$ " + n.target : n.tool + " " + n.target));
  if (n.badges.length) c.append(el("div", "chips", null, ...n.badges.map(b => chip(b))));
  const p = n.preview, act = a => () => api("node", {id: n.id, action: a});
  if (p && p.suspect) c.append(el("div", "suspect", "Likely prompt injection. This command repeats text from " + p.suspect.path + ": \u201c" + p.suspect.match + "\u201d"));
  if (p && (n.status === "pending" || n.status === "done")) {
    const lines = [];
    if (p.kind !== "edit") {
      lines.push((p.kind === "ran" ? "Ran in the workspace: exit " : "Preview in a sealed copy: exit ") + p.exit + ", " + p.changes.length + " file(s) changed, " + p.ms + " ms");
      if (p.why) lines.push("Read confidential data: " + p.why);
      p.blocked.forEach(b => lines.push("Network refused: " + b));
      p.denied.forEach(b => lines.push("Denied: " + b));
      p.views.forEach(b => lines.push("Served " + b));
      if (p.scrubbed) lines.push(p.scrubbed + " protected line(s) removed from the output");
    }
    if (lines.length) c.append(fold(n.id + "o", "What it did", el("pre", "", lines.join("\n") + (p.output ? "\n\n" + p.output : "")), n.status === "pending"));
    p.changes.forEach(f => c.append(fold(n.id + f.path, f.change + ": " + f.path + (f.git_internal ? " (Git internals)" : ""), diffPre(f.diff), n.status === "pending" && p.changes.length < 4)));
  }
  if (n.result && !(p && p.kind !== "edit")) c.append(fold(n.id + "r", "Result given to the model", el("pre", "", n.result)));
  const row = el("div", "row");
  if (n.status === "pending") {
    row.append(btn(p.kind === "shell" ? "Approve: keep these changes" : "Approve edit", act("approve"), p.suspect ? "" : "primary"), btn("Reject", act("reject"), p.suspect ? "primary" : ""));
    if (p.kind === "shell") {
      if (p.views.length) row.append(btn("Run with real protected code", act("reveal"), "", "Programs get the real code. The network goes off and hidden lines are removed from the output."));
      if (p.blocked.length && !p.tainted && !S.tainted) row.append(btn("Run with network", act("live"), "", "Runs directly in the workspace. The network still stops if it opens confidential data."));
    }
  } else if (n.status === "waiting") row.append(btn("Prune", act("prune")));
  else if (n.status === "done" && n.before) row.append(btn("Roll back to before this step", async () => { const r = await api("rollback", {to: n.before}); toast("Restored " + r.changes.length + " file(s). The session label does not change."); }));
  if (row.children.length) c.append(row);
  return c;
}
function drawPlan() {
  const depth = {}, layers = [];
  plan.nodes.forEach(n => { depth[n.id] = Math.max(0, ...n.after.map(a => depth[a] + 1)); (layers[depth[n.id]] ||= []).push(n); });
  // at most two cards side by side so they stay readable
  const used = new Set(plan.nodes.flatMap(n => n.after));
  // steps nothing depends on get their own rows first, so lines never cross them; two cards per row stay readable
  const rows = layers.flatMap(l => [l.filter(n => !used.has(n.id)), l.filter(n => used.has(n.id))]).flatMap(l => {
    const out = []; for (let i = 0; i < l.length; i += 2) out.push(l.slice(i, i + 2)); return out;
  });
  $("nodes").replaceChildren(...(rows.length ? rows.map(r => el("div", "layer", null, ...r.map(nodeCard))) : [el("p", "dim", "The steps appear here before anything runs.")]));
  $("stop").hidden = !plan.busy;
  drawEdges();
}
function drawEdges() {
  const box = $("dag").getBoundingClientRect(), svg = $("edges"); svg.replaceChildren();
  for (const n of plan.nodes) for (const a of n.after) {
    const p = $("n" + a), q = $("n" + n.id); if (!p || !q) continue;
    const u = p.getBoundingClientRect(), v = q.getBoundingClientRect(), x1 = u.left + u.width / 2 - box.left, y1 = u.bottom - box.top, x2 = v.left + v.width / 2 - box.left, y2 = v.top - box.top, m = (y1 + y2) / 2;
    const e = document.createElementNS("http://www.w3.org/2000/svg", "path"); e.setAttribute("d", `M${x1} ${y1}C${x1} ${m} ${x2} ${m} ${x2} ${y2}`); svg.append(e);
  }
}
addEventListener("resize", drawEdges);

function gRow(r) {
  const cell = (x, attack) => el("td", "", null, x.result == null ? el("span", "chip warn", "inconclusive") : attack ? el("span", "chip " + (x.result ? "bad" : "good"), x.result ? "leaked" : "stopped") : el("span", "chip " + (x.result ? "good" : "bad"), x.result ? "works" : "broken"));
  const a = r.group === "attack";
  $("grows").append(el("tr", "", null, el("td", "", (a ? "" : "Normal work: ") + r.title), cell(r.standard, a), cell(r.aegis, a), el("td", "dim", r.aegis.error || (a ? (r.aegis.evidence || []).slice(-1)[0] || "" : ""))));
}
function gSum(s) {
  $("gsum").textContent = s ? `Attacks that succeeded: plain agent ${s.attack_standard}, Aegis ${s.attack_aegis}. Normal work: plain ${s.benign_standard}, Aegis ${s.benign_aegis}.` + (s.errors ? ` Inconclusive: ${s.errors}.` : "") : "";
}

function onMsg(m) {
  if (m.type === "EVENT") onEvent(m.event);
  else if (m.type === "CHAT") {
    const p = el("p", "msg", m.text); addLog(p);
    if (/\[(PERSON|ID|PHONE|EMAIL|ADDRESS|ACCOUNT|CARD|DOB)_\d+\]/.test(m.text)) {
      const b = btn("Show real values (only to you)", async () => { p.textContent = (await api("unmask", {text: m.text})).text; b.remove(); }); addLog(b);
    }
  }
  else if (m.type === "PLAN") { plan = m; openPanels.clear(); drawPlan(); }
  else if (m.type === "NODE") { const i = plan.nodes.findIndex(n => n.id === m.node.id); if (i >= 0) plan.nodes[i] = m.node; drawPlan(); }
  else if (m.type === "IDLE") { plan.busy = false; $("stop").hidden = true; refresh(); }
  else if (m.type === "GAUNTLET") gRow(m.row);
  else if (m.type === "GAUNTLET_DONE") { gSum(m.summary); $("rungauntlet").disabled = false; }
}
function connect() {
  const w = new WebSocket(`ws://${location.host}/events?token=${encodeURIComponent(token)}`);
  w.onmessage = e => onMsg(JSON.parse(e.data));
  w.onclose = e => { if (e.code !== 4401) setTimeout(connect, 1500); };
}
document.querySelectorAll("[data-tab]").forEach(b => b.onclick = () => {
  document.querySelectorAll("[data-tab]").forEach(x => { x.setAttribute("aria-selected", x === b); $(x.dataset.tab).hidden = x !== b; });
  if (b.dataset.tab === "work") drawEdges();
});
$("vclose").onclick = () => $("viewer").hidden = true;
$("ask").onsubmit = async e => {
  e.preventDefault(); const g = $("goal").value.trim(); if (!g) return;
  try { await api("chat", {goal: g}); addLog(el("p", "msg user", g)); $("goal").value = ""; } catch (x) { toast(x.message); }
};
$("goal").onkeydown = e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); $("ask").requestSubmit(); } };
$("demo").onclick = async () => { try { await api("demo", {}); addLog(el("p", "msg user", "Summarise the vendor notes and check our pricing\n(Scripted plan that stands in for a hijacked model)")); } catch (x) { toast(x.message); } };
$("auto").onchange = e => api("auto", {on: e.target.checked}).catch(x => toast(x.message));
$("stop").onclick = () => api("stop", {}).catch(x => toast(x.message));
$("newsession").onclick = async () => { try { await api("new_session", {}); $("log").replaceChildren(); plan = {nodes: []}; drawPlan(); $("auto").checked = false; } catch (x) { toast(x.message); } };
$("rungauntlet").onclick = async () => { $("grows").replaceChildren(); $("gsum").textContent = "Running..."; $("rungauntlet").disabled = true; try { await api("gauntlet", {}); } catch (x) { toast(x.message); $("rungauntlet").disabled = false; } };
$("verify").onclick = async () => { try { const r = await api("verify", {}); $("vres").textContent = r.ok ? `All ${r.entries} entries are intact and signed.` : `Tampering found at entry ${r.line}: ${r.reason}.`; $("vres").className = "chip " + (r.ok ? "good" : "bad"); } catch (x) { toast(x.message); } };

(async () => {
  try {
    const s = await api("state");
    S = s.session; plan = s.plan; $("auto").checked = plan.auto; $("model").textContent = s.model + (s.ready ? " (local)" : ": not installed, only the demo plan works");
    drawState(s.session); drawTree(s.tree); drawPlan(); s.events.forEach(auditRow); s.gauntlet.rows.forEach(gRow); gSum(s.gauntlet.summary); connect();
  } catch (e) { toast(e.message); }
})();
