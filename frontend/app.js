"use strict";
/* VibeAudit UI. No frameworks, no build step. All dynamic text is inserted with textContent / text nodes
   (never innerHTML), because scanned code is untrusted and our own auditor should pass its own audit. */

const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const VERDICTS = { confirmed: "Confirmed", needs_validation: "Needs validation", rejected: "Rejected (false positive)" };
const AUTH = { protected: "Protected", unprotected: "Unprotected", unknown: "Unknown, verify" };
const root = document.getElementById("app");
const state = { health: null, scan: null, tab: "findings", sev: "All", selected: null, modal: false, error: "", busy: "",
                consent: false, file: null, folderFiles: null, folderPath: "", ignoreTests: false, filterTests: "all",
                repo: "", name: "", useAi: true, live: "", copied: "", generator: "", view: "main",
                plan: null, picked: new Set(), whatif: null, scans: null, owasp: null, lessons: null, rules: null, bench: null,
                loading: {}, share: null, shareOpen: false, quiz: {}, learnOpen: {}, confirmDelete: false, notice: "",
                paste: "", pasteName: "app.py", baseline: null, baselineName: "", paths: null, history: null, hi: null, showHi: {},
                asks: {}, rescanRepo: "", acceptReason: "", confirmClear: false };
const GENERATORS = ["", "Gemini", "ChatGPT", "Claude", "Cursor / Copilot", "Other AI", "Written by hand"];
const STATUS = { open: "Open", in_progress: "In progress", fixed: "Fixed", accepted: "Accepted risk" };
let syncStart = () => {};
let pollTimer = null;

/* ---------- tiny DOM helper ---------- */
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "checked" || k === "disabled" || k === "value") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid);
  return el;
}
function svg(tag, attrs) {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  return e;
}
const shield = () => {
  const s = svg("svg", { width: 26, height: 26, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", style: "color:var(--accent)", "stroke-width": 2, "aria-hidden": "true" });
  s.append(svg("path", { d: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" }), svg("path", { d: "M8.5 12l2.5 2.5 4.5-5" }));
  return s;
};
function ring(score) {
  const C = 2 * Math.PI * 60, color = score >= 85 ? "#E5A93C" : score >= 60 ? "#F59E0B" : "#EF4444";
  const s = svg("svg", { viewBox: "0 0 150 150", width: 150, height: 150, role: "img", "aria-label": `Security score ${score} out of 100` });
  const t = svg("text", { x: 75, y: 84, "text-anchor": "middle", "font-size": 40, "font-weight": 700, fill: "currentColor" });
  const u = svg("text", { x: 75, y: 104, "text-anchor": "middle", "font-size": 13, style: "fill:var(--muted)" });
  t.textContent = String(score); u.textContent = "out of 100";
  s.append(svg("circle", { cx: 75, cy: 75, r: 60, fill: "none", style: "stroke:var(--beige)", "stroke-width": 14 }),
    svg("circle", { cx: 75, cy: 75, r: 60, fill: "none", stroke: color, "stroke-width": 14, "stroke-linecap": "round",
      "stroke-dasharray": `${(C * score) / 100} ${C}`, transform: "rotate(-90 75 75)" }), t, u);
  return s;
}

/* ---------- API ---------- */
async function api(path, opts) {
  const r = await fetch(path, opts);
  let body = null;
  try { body = await r.json(); } catch (_) { /* not JSON */ }
  if (!r.ok) {
    const d = body && body.detail;
    throw new Error(typeof d === "string" ? d : d ? JSON.stringify(d) : `Request failed (${r.status})`);
  }
  return body;
}
const findingById = (id) => state.scan && state.scan.findings.find((f) => f.id === id);

async function runScan(file) {
  const fd = new FormData();
  if (state.folderFiles && state.folderFiles.length) {
    for (const f of state.folderFiles) {
      fd.append("files", f, f.webkitRelativePath || f.name);
    }
  } else if (file) {
    fd.append("file", file, file.name);
  }
  if (state.folderPath && state.folderPath.trim()) {
    fd.append("folder_path", state.folderPath.trim());
  }
  fd.append("consent", "true");
  const fallbackName = (state.folderFiles && state.folderFiles[0]?.webkitRelativePath?.split("/")[0]) ||
                       (state.folderPath && state.folderPath.trim().replace(/[\\/]+$/, "").split(/[\\/]/).pop()) ||
                       (file ? file.name.replace(/\.zip$/i, "") : "project");
  fd.append("project_name", state.name.trim() || fallbackName || "project");
  fd.append("generator", state.generator);
  if (state.baseline) fd.append("baseline", new Blob([JSON.stringify(state.baseline)], { type: "application/json" }), "baseline.json");
  fd.append("use_gemini", String(state.useAi && state.health && state.health.gemini_configured));
  if (state.live.trim()) fd.append("live_url", state.live.trim());
  if (state.ignoreTests) fd.append("ignore_tests", "true");
  await submit("/scan", fd, "Scanning your project…");
}
async function runGithub() {
  await submit("/scan/github", JSON.stringify({ repo_url: state.repo.trim(), project_name: state.name.trim(), generator: state.generator, baseline: state.baseline, consent: true,
    use_gemini: !!(state.useAi && state.health && state.health.gemini_configured), live_url: state.live.trim() || null }),
    "Downloading and scanning the repository…", { "Content-Type": "application/json" });
}
async function runRescan(file) {
  const fd = new FormData();
  fd.append("file", file, file.name);
  fd.append("consent", "true");
  fd.append("previous_scan_id", state.scan.scan_id);
  fd.append("use_gemini", String(state.useAi && state.health && state.health.gemini_configured));
  await submit("/rescan", fd, "Re-scanning the patched version…");
}
async function submit(path, body, message, headers) {
  state.error = ""; state.notice = ""; state.busy = message; state.selected = null; render();
  try {
    state.scan = await api(path, { method: "POST", body, headers });
    state.tab = "findings"; state.sev = "All"; touch(true);
    schedulePoll();
  } catch (e) { state.error = e.message; }
  state.busy = ""; render();
}
function schedulePoll() {
  clearTimeout(pollTimer);
  if (!state.scan || state.scan.status !== "enriching") return;
  const id = state.scan.scan_id, started = Date.now();
  const tick = async () => {
    try {
      const s = await api(`/scan/${id}`);
      if (state.scan && state.scan.scan_id === id) {
        const cmp = state.scan.comparison;
        state.scan = s; if (cmp && !s.comparison) s.comparison = cmp;
        touch(false);
        render();
        if (s.status === "enriching" && Date.now() - started < 180000) pollTimer = setTimeout(tick, 1500);
      }
    } catch (_) { /* keep the current results */ }
  };
  pollTimer = setTimeout(tick, 1500);
}
async function loadDemo(name) {
  try {
    const r = await fetch(`/demo/${name}.zip`);
    if (!r.ok) throw new Error("Demo project is not available.");
    return new File([await r.blob()], `${name}.zip`, { type: "application/zip" });
  } catch (e) { state.error = e.message; render(); return null; }
}
async function patch(f, body) {
  try {
    const cmp = state.scan.comparison;
    state.scan = await api(`/scan/${state.scan.scan_id}/findings/${f.id}`, {
      method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    if (cmp && !state.scan.comparison) state.scan.comparison = cmp;
    state.error = ""; touch(true);
  } catch (e) { state.error = e.message; }
  render();
}
async function applyFix(f) {
  try {
    const res = await api(`/scan/${state.scan.scan_id}/findings/${f.id}/apply-fix`, { method: "POST" });
    state.scan = res.scan;
    state.error = "";
    state.notice = `Fix applied to ${res.applied.file} (backup saved as ${res.applied.backup}).`;
    touch(true);
  } catch (e) { state.error = e.message; }
  render();
}
async function undoFix(f) {
  try {
    const res = await api(`/scan/${state.scan.scan_id}/findings/${f.id}/undo-fix`, { method: "POST" });
    state.scan = res.scan;
    state.error = "";
    state.notice = `Restored ${res.restored.file} from backup (${res.restored.backup}).`;
    touch(true);
  } catch (e) { state.error = e.message; }
  render();
}
async function copy(text, label) {
  try { await navigator.clipboard.writeText(text); state.copied = label; } catch (_) { state.copied = "Copy failed"; }
  render();
  setTimeout(() => { state.copied = ""; render(); }, 1500);
}

function touch(full) {
  state.plan = null; state.scans = null; state.paths = null; state.history = null;
  if (full) { state.picked = new Set(); state.whatif = null; }
}
async function ensure(key, path) {            // fetch once (or again after touch()) and re-render when it arrives
  if (state[key] || state.loading[key]) return;
  state.loading[key] = true;
  try { state[key] = await api(path); } catch (e) { state.error = e.message; state[key] = key === "plan" ? { current: 0, final: 0, items: [] } : null; }
  state.loading[key] = false; render();
}
async function togglePick(item, on) {
  for (const id of item.finding_ids) on ? state.picked.add(id) : state.picked.delete(id);
  try {
    state.whatif = state.picked.size ? await api(`/scan/${state.scan.scan_id}/whatif`, { method: "POST",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify({ fix_ids: [...state.picked] }) }) : null;
  } catch (e) { state.error = e.message; }
  render();
}
async function openShare(hours) {
  try {
    state.share = await api(`/scan/${state.scan.scan_id}/share`, { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hours: hours || 2 }) });
    state.shareOpen = true;
  } catch (e) { state.error = e.message; }
  render();
}
async function revokeShare() {
  try { await api(`/shared/${state.share.token}`, { method: "DELETE" }); } catch (_) { /* already gone */ }
  state.share = null; state.shareOpen = false; render();
}
async function deleteScan() {
  if (!state.confirmDelete) {
    state.confirmDelete = true; render();
    setTimeout(() => { if (state.confirmDelete) { state.confirmDelete = false; render(); } }, 4000);
    return;
  }
  try {
    await api(`/scan/${state.scan.scan_id}`, { method: "DELETE" });
    clearTimeout(pollTimer); state.scan = null; state.file = null; state.repo = ""; state.consent = false; state.confirmDelete = false;
    state.share = null; state.shareOpen = false; state.selected = null; touch(true);
    state.notice = "Scan deleted. Nothing from it is kept on the server.";
  } catch (e) { state.error = e.message; state.confirmDelete = false; }
  render();
}
function summaryText(s) {
  const top = s.findings.filter((f) => f.verdict !== "rejected").slice(0, 3).map((f) => `${f.title} in ${f.file}`).join("; ");
  return `${s.project_name}: security score ${s.score} out of 100, rated ${s.rating}. ${s.counts.Critical} critical, ${s.counts.High} high, ` +
    `${s.counts.Medium} medium and ${s.counts.Low} low findings. ${top ? "Top issues: " + top + "." : "No findings."} Human review is recommended for every finding.`;
}
function speak(text) {
  if (!("speechSynthesis" in window)) return;
  window.speechSynthesis.cancel();
  const u = new SpeechSynthesisUtterance(text); u.rate = 0.95;
  window.speechSynthesis.speak(u);
}

async function runPaste() {
  const name = (state.pasteName.trim() || "app.py").replace(/^\/+/, "");
  await submit("/scan/paste", JSON.stringify({ project_name: state.name.trim() || "pasted-project", generator: state.generator, baseline: state.baseline,
    consent: true, files: { [name]: state.paste }, use_gemini: !!(state.useAi && state.health && state.health.gemini_configured),
    live_url: state.live.trim() || null }), "Scanning the pasted code…", { "Content-Type": "application/json" });
}
async function runRescanGithub() {
  await submit("/rescan/github", JSON.stringify({ previous_scan_id: state.scan.scan_id, repo_url: state.rescanRepo.trim(), consent: true,
    use_gemini: !!(state.useAi && state.health && state.health.gemini_configured) }), "Downloading and re-scanning from GitHub…", { "Content-Type": "application/json" });
}
async function onBaselineFile(file) {
  if (!file) { state.baseline = null; state.baselineName = ""; return; }
  try {
    const data = JSON.parse(await file.text());
    if (!data || !Array.isArray(data.entries)) throw new Error("not a baseline");
    state.baseline = data; state.baselineName = file.name; state.error = "";
  } catch (_) { state.baseline = null; state.baselineName = ""; state.error = "That file is not a VibeAudit baseline (expected the JSON you get from “Download baseline”)."; }
  render();
}
async function askFinding(f, question) {
  state.asks[f.id] = { busy: true, q: question, a: "", err: "" }; render();
  try {
    const r = await api(`/scan/${state.scan.scan_id}/findings/${f.id}/ask`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ question }) });
    state.asks[f.id] = { busy: false, q: question, a: r.answer, err: "" };
  } catch (e) { state.asks[f.id] = { busy: false, q: question, a: "", err: e.message }; }
  render();
}
async function clearHistory() {
  if (!state.confirmClear) { state.confirmClear = true; render(); setTimeout(() => { if (state.confirmClear) { state.confirmClear = false; render(); } }, 4000); return; }
  try { await api("/history", { method: "DELETE" }); state.history = null; } catch (e) { state.error = e.message; }
  state.confirmClear = false; render();
}
const systemDark = () => !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
const currentTheme = () => document.documentElement.dataset.theme || (systemDark() ? "dark" : "light");
const themeLabel = () => (currentTheme() === "dark" ? "Light mode" : "Dark mode");
function applyTheme() {
  let t = null;
  try { t = localStorage.getItem("vibeaudit-theme"); } catch (_) { /* storage can be blocked */ }
  if (t === "dark" || t === "light") document.documentElement.dataset.theme = t;
}
function toggleTheme() {
  const next = currentTheme() === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("vibeaudit-theme", next); } catch (_) { /* ignore */ }
  render();
}

/* ---------- shared pieces ---------- */
const sevBadge = (band) => h("span", { class: `badge sev-${band}` }, band);
const verdictBadge = (v) => h("span", { class: `badge v-${v}` }, VERDICTS[v] || v);
const section = (title, ...body) => h("div", { class: "sec" }, h("h3", {}, title), ...body);
const errorBox = () => state.error ? h("div", { class: "error", role: "alert" }, state.error) : null;

function topBar() {
  const hl = state.health;
  return h("header", { class: "bar" },
    h("div", { class: "brand", onclick: () => { state.view = "main"; state.selected = null; render(); } },
      h("img", { src: "assets/rakshak_logo.png", alt: "RakshakAI Emblem", class: "brand-logo" }),
      h("div", { class: "brand-text-wrap" },
        h("div", { class: "brand-title" }, "Rakshak", h("span", { class: "brand-accent" }, "AI")),
        h("span", { class: "brand-tagline" }, "DevSecOps Intelligence")
      )
    ),
    h("div", { class: "row", style: "gap:12px;align-items:center" },
      h("button", { class: "link", id: "nav-rules", onclick: () => { state.view = state.view === "rules" ? "main" : "rules"; state.selected = null; render(); } },
        state.view === "rules" ? "← Back to scanner" : "Rules & benchmark"),
      h("a", { class: "link", href: "/starter-pack.zip" }, "Secure starter pack"),
      h("button", { class: "link", id: "theme-toggle", onclick: toggleTheme }, themeLabel()),
      h("span", { class: "status-indicator" },
        h("span", { class: "status-dot" }),
        "Active Protection"
      ),
      hl ? h("span", { class: "chip" }, hl.gemini_configured ? `Gemini 3.5 (${hl.model})` : "Built-in explanations") : null));
}

/* ---------- start screen ---------- */
function startView() {
  const startBtn = h("button", { class: "btn primary big", disabled: true, onclick: () => {
    if (state.folderFiles && state.folderFiles.length) runScan(null);
    else if (state.folderPath.trim()) runScan(null);
    else if (state.file) runScan(state.file);
    else if (state.repo.trim()) runGithub();
    else runPaste();
  } }, "Start scan");
  const dropTitle = h("strong", {}, "Drop your project ZIP or folder here");
  const zipInput = h("input", { type: "file", id: "zip", accept: ".zip,application/zip", class: "sr-only", "aria-label": "Project ZIP file",
    onchange: (e) => { state.file = e.target.files[0] || null; state.folderFiles = null; state.folderPath = ""; syncStart(); } });
  const folderInput = h("input", { type: "file", id: "folder-input", webkitdirectory: "", directory: "", multiple: true, class: "sr-only", "aria-label": "Project folder",
    onchange: (e) => { state.folderFiles = Array.from(e.target.files || []); state.file = null; state.folderPath = ""; syncStart(); } });
  const drop = h("div", { class: "drop",
    ondragover: (e) => { e.preventDefault(); drop.classList.add("over"); },
    ondragleave: () => drop.classList.remove("over"),
    ondrop: async (e) => {
      e.preventDefault();
      drop.classList.remove("over");
      const items = e.dataTransfer.items;
      if (items && items.length > 0 && items[0].webkitGetAsEntry) {
        const entry = items[0].webkitGetAsEntry();
        if (entry && entry.isDirectory) {
          const gathered = [];
          async function readDir(dirEntry, p = "") {
            const reader = dirEntry.createReader();
            const readBatch = () => new Promise((res, rej) => reader.readEntries(res, rej));
            let entries;
            do {
              entries = await readBatch();
              for (const ent of entries) {
                if (ent.isFile) {
                  const f = await new Promise((res, rej) => ent.file(res, rej));
                  Object.defineProperty(f, "webkitRelativePath", { value: (p ? p + "/" : "") + ent.name, configurable: true });
                  gathered.push(f);
                } else if (ent.isDirectory) {
                  if (![".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"].includes(ent.name)) {
                    await readDir(ent, (p ? p + "/" : "") + ent.name);
                  }
                }
              }
            } while (entries && entries.length > 0);
          }
          await readDir(entry, entry.name);
          if (gathered.length > 0) {
            state.folderFiles = gathered;
            state.file = null;
            state.folderPath = "";
            syncStart();
            return;
          }
        }
      }
      const files = Array.from(e.dataTransfer.files || []);
      if (files.length > 1) {
        state.folderFiles = files;
        state.file = null;
        state.folderPath = "";
      } else if (files.length === 1) {
        state.file = files[0];
        state.folderFiles = null;
        state.folderPath = "";
      }
      syncStart();
    } },
    dropTitle,
    h("span", { class: "muted" }, "Flask, FastAPI, Express or React projects. Directly choose a folder or ZIP file."),
    h("div", { class: "row", style: "flex-wrap:wrap;justify-content:center;gap:8px" },
      h("button", { class: "btn", onclick: () => folderInput.click() }, "📁 Choose Folder"),
      h("button", { class: "btn ghost", onclick: () => zipInput.click() }, "📦 Choose ZIP"),
      h("button", { class: "btn ghost", onclick: async () => { const f = await loadDemo("taskboard"); if (f) { state.file = f; state.folderFiles = null; state.folderPath = ""; state.name = "TaskBoard"; render(); } } }, "Demo: TaskBoard")),
    zipInput, folderInput);
  syncStart = () => {
    const hasInput = !!(state.file || (state.folderFiles && state.folderFiles.length) || state.folderPath.trim() || state.repo.trim() || state.paste.trim());
    startBtn.disabled = !(hasInput && state.consent) || !!state.busy;
    if (state.folderFiles && state.folderFiles.length) {
      const rootName = state.folderFiles[0]?.webkitRelativePath?.split("/")[0] || `${state.folderFiles.length} files`;
      dropTitle.textContent = `Selected folder: ${rootName} (${state.folderFiles.length} files)`;
    } else if (state.folderPath.trim()) {
      dropTitle.textContent = `Local path: ${state.folderPath.trim()}`;
    } else if (state.file) {
      dropTitle.textContent = `Selected: ${state.file.name}`;
    } else {
      dropTitle.textContent = "Drop your project ZIP or folder here";
    }
  };
  const aiOk = state.health && state.health.gemini_configured;
  const view = h("main", { class: "narrow" },
    state.notice ? h("div", { class: "banner good", role: "status" }, state.notice) : null,
    h("div", { class: "field", style: "gap:12px" },
      h("h1", {}, "Audit an AI-generated app before you ship it"),
      h("p", { class: "muted", style: "font-size:17px;margin:0" }, "Upload your project. RakshakAI finds common security mistakes, shows the evidence and suggests a fix. A human always makes the final call.")),
    h("div", { class: "card", style: "display:flex;flex-direction:column;gap:18px" },
      errorBox(), drop,
      h("div", { class: "field" }, h("label", { for: "folderpath" }, "Or enter local folder path on disk"),
        h("input", { type: "text", id: "folderpath", value: state.folderPath, placeholder: "e.g. E:\\GODS EYE VIEW or /path/to/project", autocomplete: "off",
          oninput: (e) => { state.folderPath = e.target.value; state.file = null; state.folderFiles = null; syncStart(); } }),
        h("span", { class: "muted" }, "Directly scans a folder already on your disk without zipping.")),
      h("div", { class: "field" }, h("label", { for: "repo" }, "Or scan a public GitHub repository"),
        h("input", { type: "text", id: "repo", value: state.repo, placeholder: "https://github.com/owner/repo", autocomplete: "off",
          oninput: (e) => { state.repo = e.target.value; syncStart(); } }),
        h("span", { class: "muted" }, "Public repositories only. The code is downloaded as a ZIP and only read.")),
      h("div", { class: "field" }, h("label", { for: "paste" }, "Or paste code"),
        h("div", { class: "row" }, h("input", { type: "text", id: "pastename", value: state.pasteName, maxlength: 80, "aria-label": "File name for the pasted code", style: "max-width:220px",
          oninput: (e) => { state.pasteName = e.target.value; } }), h("span", { class: "muted" }, "File name (use requirements.txt to check dependencies)")),
        h("textarea", { id: "paste", rows: 6, placeholder: "Paste a file here, for example your app.py", spellcheck: "false", value: state.paste,
          oninput: (e) => { state.paste = e.target.value; syncStart(); } }),
        h("span", { class: "muted" }, "Order of use: Folder / Path / ZIP, then GitHub URL, then pasted code.")),
      h("div", { class: "field" }, h("label", { for: "baseline-file" }, "Baseline file (optional)"),
        h("input", { type: "file", id: "baseline-file", accept: ".json,application/json", onchange: (e) => onBaselineFile(e.target.files[0]) }),
        h("span", { class: "muted" }, state.baselineName ? `Using baseline: ${state.baselineName}. Findings you accepted earlier stay listed but are not counted.` : "A list of findings you accepted earlier, from “Download baseline”. Keeps noisy results under control between scans.")),
      h("div", { class: "field" }, h("label", { for: "gen" }, "Which AI wrote this code? (optional)"),
        h("select", { id: "gen", onchange: (e) => { state.generator = e.target.value; } },
          GENERATORS.map((g) => h("option", { value: g, selected: g === state.generator ? true : null }, g || "Not specified"))),
        h("span", { class: "muted" }, "Only used for the Compare AI tools view.")),
      h("div", { class: "field" }, h("label", { for: "pname" }, "Project name"),
        h("input", { type: "text", id: "pname", value: state.name, maxlength: 80, oninput: (e) => { state.name = e.target.value; } })),
      h("div", { class: "field" }, h("label", { for: "live" }, "Optional: running local app for passive checks"),
        h("input", { type: "text", id: "live", value: state.live, placeholder: "http://localhost:5000", oninput: (e) => { state.live = e.target.value; } }),
        h("span", { class: "muted" }, "Only localhost is allowed. GET requests only.")),
      h("label", { class: "row", style: "gap:10px" },
        h("input", { type: "checkbox", id: "ignore-tests", checked: state.ignoreTests, onchange: (e) => { state.ignoreTests = e.target.checked; } }),
        h("span", {}, "Exclude test and mock files from penalty (filters out mock secrets and test asserts)")),
      h("label", { class: "row", style: "gap:10px" },
        h("input", { type: "checkbox", id: "ai", checked: state.useAi && aiOk, disabled: !aiOk, onchange: (e) => { state.useAi = e.target.checked; } }),
        h("span", {}, aiOk ? "Add Gemini explanations and triage (5-in-1 fast batching)" : "Gemini explanations are off (no API key on the server)")),
      h("label", { class: "consent" },
        h("input", { type: "checkbox", id: "consent", checked: state.consent, onchange: (e) => { state.consent = e.target.checked; syncStart(); } }),
        h("span", {}, "I own this application or am authorized to test it.")),
      startBtn,
      state.busy ? h("p", { class: "muted", role: "status" }, state.busy) : null),
    h("ul", { class: "chips", style: "list-style:none;margin:0;padding:0" },
      ["Secrets are masked", "Live checks: localhost only", "GET and HEAD requests only", "Code is never executed", "Scans are forgotten after 1 hour"].map((t) => h("li", { class: "chip" }, t))));
  queueMicrotask(syncStart);
  return view;
}

/* ---------- dashboard ---------- */
function dashboard() {
  const s = state.scan, c = s.comparison;
  const visible = s.findings.filter((f) => {
    if (state.sev !== "All" && f.band !== state.sev) return false;
    if (state.filterTests === "no-tests" && f.is_test) return false;
    if (state.filterTests === "only-tests" && !f.is_test) return false;
    return true;
  });
  const rescanInput = h("input", { type: "file", accept: ".zip,application/zip", class: "sr-only", "aria-label": "Patched project ZIP",
    onchange: (e) => e.target.files[0] && runRescan(e.target.files[0]) });
  const speechOk = "speechSynthesis" in window;
  const banners = [
    s.status === "enriching" ? h("div", { class: "banner", role: "status" }, "Gemini is writing explanations. Findings below are already usable and will update shortly.") : null,
    c ? h("div", { class: "banner good", role: "status" },
      h("strong", {}, `Re-scan: ${c.old_score} → ${c.new_score} (${c.delta >= 0 ? "+" : ""}${c.delta}). `),
      `${c.resolved.length} resolved, ${c.new.length} new, ${c.unchanged_count} unchanged.`) : null,
    s.live_checked ? h("div", { class: "banner" }, s.live_checked) : null,
    s.ai_status && s.ai_status.startsWith("failed") ? h("div", { class: "banner warn" }, s.ai_status) : null,
  ];
  const counts = h("div", { class: "counts" }, SEVERITIES.map((b) =>
    h("button", { class: `count sev-${b}`, "aria-pressed": String(state.sev === b), "aria-label": `${s.counts[b]} ${b} findings, filter`,
      onclick: () => { state.sev = state.sev === b ? "All" : b; render(); } }, h("b", {}, String(s.counts[b])), b)));
  const tabs = [["findings", `Findings (${s.findings.length})`], ["endpoints", `Endpoints (${s.endpoints.length})`], ["plan", "Fix plan"],
                ["coverage", "Coverage"], ["paths", "Attack paths"], ["history", "History"], ["compare", "Compare AI tools"]];
  const body = { findings: () => findingsTable(visible, s), endpoints: () => endpointsTable(s), plan: () => planView(s),
                 coverage: () => coverageView(s), compare: () => compareView(s), paths: () => pathsView(s), history: () => historyView(s) }[state.tab]();
  return h("div", { class: "wrap" },
    h("p", { class: "sr-only", id: "sr-summary" }, summaryText(s)),
    h("div", { class: "head" },
      h("div", {}, h("h1", { style: "font-size:30px" }, s.project_name),
        h("span", { class: "muted" }, `${s.files_scanned} files · ${s.created_at}` + (s.generator ? ` · written by ${s.generator}` : "") + (s.source_repo ? ` · github.com/${s.source_repo}` : ""))),
      h("div", { class: "actions" },
        h("button", { class: "btn", onclick: () => rescanInput.click() }, "Re-scan patched ZIP"),
        h("button", { class: "btn ghost", onclick: async () => { const f = await loadDemo("taskboard_fixed"); if (f) runRescan(f); } }, "Re-scan with demo fix"),
        h("a", { class: "btn ghost", href: `/report/${s.scan_id}?format=html&download=true` }, "Export HTML"),
        h("a", { class: "btn primary", href: `/report/${s.scan_id}?format=md&download=true` }, "Export Markdown"),
        h("button", { class: "btn ghost", onclick: () => { clearTimeout(pollTimer); state.scan = null; state.file = null; state.repo = ""; state.consent = false; state.shareOpen = false; render(); } }, "New scan"),
        rescanInput)),
    h("div", { class: "actions tools" },
      h("button", { class: "btn small ghost", id: "share-btn", onclick: () => openShare(2) }, "Share report (link + QR)"),
      h("button", { class: "btn small ghost", id: "speak-btn", disabled: !speechOk, onclick: () => speak(summaryText(s)) }, speechOk ? "Read summary aloud" : "Read aloud (not supported in this browser)"),
      h("a", { class: "btn small ghost", id: "rules-file", href: `/scan/${s.scan_id}/rules-file` }, "Download AGENTS.md rules"),
      h("a", { class: "btn small ghost", id: "badge-file", href: `/badge/${s.scan_id}.svg` }, "Download score badge"),
      s.patch ? h("a", { class: "btn small ghost", id: "patch-file", href: `/scan/${s.scan_id}/patch` }, "Download safe fixes (.patch)") : null,
      h("a", { class: "btn small ghost", id: "baseline-file-dl", href: `/scan/${s.scan_id}/baseline.json` }, "Download baseline"),
      h("a", { class: "btn small ghost", id: "pdf-file", href: `/report/${s.scan_id}?format=pdf&download=true` }, "Export PDF"),
      h("a", { class: "btn small ghost", id: "sarif-file", href: `/report/${s.scan_id}?format=sarif&download=true` }, "Export SARIF"),
      h("button", { class: "btn small ghost", id: "print-btn", onclick: () => window.print() }, "Print / Save as PDF"),
      h("button", { class: "btn small ghost", id: "delete-scan", onclick: deleteScan }, state.confirmDelete ? "Click again to delete now" : "Delete this scan now")),
    h("div", { class: "row", id: "rescan-row", style: "margin:-4px 0 14px" },
      h("input", { type: "text", id: "rescan-repo", value: state.rescanRepo, placeholder: "Re-scan from GitHub: https://github.com/owner/repo/tree/fixed-branch", "aria-label": "GitHub URL to re-scan",
        style: "flex:1;min-width:260px", oninput: (e) => { state.rescanRepo = e.target.value; } }),
      h("button", { class: "btn small", id: "rescan-gh", onclick: () => state.rescanRepo.trim() && runRescanGithub() }, "Re-scan from GitHub")),
    errorBox(), ...banners,
    h("div", { class: "grid" },
      h("aside", { class: "side" },
        h("div", { class: "card score" }, ring(s.score), h("div", { class: "label" }, `Security score: ${s.rating}`),
          s.badges.length ? h("div", { class: "chips awards", style: "justify-content:center;margin-top:8px" }, s.badges.map((b) => h("span", { class: "chip award" }, "★ " + b))) : null,
          h("button", { class: "link", style: "margin-top:8px", onclick: () => { state.modal = true; render(); } }, "How is this scored?")),
        counts,
        s.notes.length ? h("p", { class: "muted" }, s.notes.join(" ")) : null,
        h("p", { class: "muted" }, "Scans stay in memory for one hour, then are forgotten. You can delete one at any time.")),
      h("section", { class: "card main" },
        h("div", { class: "tabs", role: "tablist" },
          tabs.map(([k, label]) => h("button", { class: "tab", role: "tab", id: `tab-${k}`, "aria-selected": String(state.tab === k), onclick: () => { state.tab = k; render(); } }, label)),
          state.tab === "findings" && state.sev !== "All" ? h("button", { class: "btn small ghost", onclick: () => { state.sev = "All"; render(); } }, `Clear filter: ${state.sev}`) : null),
        body)));
}
function findingsTable(rows, s) {
  const testCount = s.findings.filter((f) => f.is_test).length;
  const filterPill = testCount ? h("div", { class: "row", style: "gap:6px;margin:8px 0 12px;align-items:center" },
    h("span", { class: "muted" }, "Test files filter:"),
    h("button", { class: `btn small ${state.filterTests === "all" ? "primary" : "ghost"}`, onclick: () => { state.filterTests = "all"; render(); } }, `All (${s.findings.length})`),
    h("button", { class: `btn small ${state.filterTests === "no-tests" ? "primary" : "ghost"}`, onclick: () => { state.filterTests = "no-tests"; render(); } }, `Exclude tests (${s.findings.length - testCount})`),
    h("button", { class: `btn small ${state.filterTests === "only-tests" ? "primary" : "ghost"}`, onclick: () => { state.filterTests = "only-tests"; render(); } }, `Only tests (${testCount})`)) : null;

  const body = rows.length ? rows.map((f) => h("tr", {},
    h("td", {}, sevBadge(f.band)),
    h("td", {}, h("button", { class: "link", onclick: () => { state.selected = f.id; render(); } }, `${f.id} · ${f.title}`),
      f.reviewed ? h("div", { class: "muted" }, "Reviewed by a human") : null),
    h("td", {}, h("code", {}, `${f.file}${f.line ? ":" + f.line : ""}`),
      f.is_test ? h("span", { class: "badge", style: "font-size:10px;margin-left:8px;background:var(--beige);color:var(--muted);border:1px solid var(--line);vertical-align:middle" }, "TEST") : null),
    h("td", {}, verdictBadge(f.verdict)),
    h("td", {}, STATUS[f.status], f.owner ? h("div", { class: "muted" }, f.owner) : null,
      f.suppressed ? h("div", { class: "muted", title: "Listed, but not counted in the score" }, "Accepted / excluded") : null))) :
    [h("tr", {}, h("td", { colspan: 5 }, s.findings.length ? "No findings match this filter." : "No findings. Nice! Remember this is not a full penetration test."))];
  return h("div", {}, filterPill, h("div", { class: "tablewrap" }, h("table", {},
    h("thead", {}, h("tr", {}, ["Severity", "Finding", "Location", "Verdict", "Status"].map((t) => h("th", { scope: "col" }, t)))), h("tbody", {}, body))),
    h("div", { class: "foot" }, `Showing ${rows.length} of ${s.findings.length}. Human review recommended for every finding.`));
}
function planView(s) {
  ensure("plan", `/scan/${s.scan_id}/plan`);
  if (!state.plan) return h("div", { class: "foot", role: "status" }, "Working out the best fix order…");
  const p = state.plan, proj = state.whatif ? state.whatif.projected : p.current;
  const rows = p.items.map((it) => h("tr", {},
    h("td", {}, h("input", { type: "checkbox", class: "pick", checked: it.finding_ids.every((id) => state.picked.has(id)),
      "aria-label": `Pretend "${it.title}" is fixed`, onchange: (e) => togglePick(it, e.target.checked) })),
    h("td", {}, h("strong", {}, it.title), h("div", { class: "muted" }, `${it.count} place${it.count > 1 ? "s" : ""}: ${it.locations.join(", ")}`)),
    h("td", {}, h("span", { class: "badge v-confirmed" }, `+${it.gain}`)), h("td", {}, String(it.score_after))));
  return h("div", {},
    h("div", { class: "banner", id: "whatif", role: "status", style: "margin:14px" }, state.picked.size ?
      `If you fix the ticked items, the score goes ${p.current} → ${proj} (${proj - p.current >= 0 ? "+" : ""}${proj - p.current}).` :
      `Score now ${p.current}. Tick items to see the projected score. Fixing everything would give ${p.final}.`),
    h("div", { class: "tablewrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Pretend fixed", "Fix this (all places)", "Score gain", "Score after"].map((t) => h("th", { scope: "col" }, t)))), h("tbody", {}, rows))),
    h("div", { class: "foot" }, "Order is greedy: biggest score gain first. A check can remove at most 15 points, so gains come from fixing every place of a check."));
}
function coverageView(s) {
  ensure("owasp", "/owasp");
  const c = s.coverage, live = s.findings.filter((f) => f.verdict !== "rejected");
  const kv = (obj) => Object.entries(obj || {}).map(([k, v]) => h("li", {}, `${k}: ${v}`));
  const cards = state.owasp ? state.owasp.map((o) => {
    const n = live.filter((f) => o.checks.includes(f.check_id)).length;
    return h("tr", {}, h("td", {}, h("strong", {}, o.id), " " + o.name),
      h("td", {}, h("span", { class: `badge ${o.level === "partial" ? "v-needs_validation" : "v-rejected"}` }, o.level === "partial" ? "Partly checked" : "Not checked")),
      h("td", {}, o.checks.join(", ") || "none"), h("td", {}, o.level === "partial" ? String(n) : "n/a"), h("td", { class: "muted" }, o.note));
  }) : [];
  return h("div", { class: "pad" },
    h("h2", {}, "What this scan covered"),
    c ? h("ul", { class: "plain" },
      h("li", {}, `${c.total_lines.toLocaleString()} lines in ${s.files_scanned} files`),
      h("li", {}, "Languages: ", Object.entries(c.files_by_language).map(([k, v]) => `${k} ${v}`).join(", ") || "none"),
      h("li", {}, "Frameworks: ", c.frameworks.join("; ") || "none detected"),
      h("li", {}, "Skipped: ", Object.entries(c.skipped).map(([k, v]) => `${v} ${k}`).join(", ") || "nothing"),
      h("li", {}, `Checks run: ${c.checks_run.join(", ")}${s.live_checked ? "" : " (live checks C11–C13 need a localhost URL)"}`)) : null,
    h("p", { class: "muted" }, "“No findings” only means these checks found nothing in these files. It is not proof the app is secure."),
    h("h2", { style: "margin-top:18px" }, "OWASP Top 10 (2021) coverage"),
    h("div", { class: "tablewrap" }, h("table", { id: "owasp-table" },
      h("thead", {}, h("tr", {}, ["Category", "Coverage", "Checks", "Findings here", "What is and is not checked"].map((t) => h("th", { scope: "col" }, t)))), h("tbody", {}, cards))));
}
function compareView(s) {
  ensure("scans", "/scans");
  if (!state.scans) return h("div", { class: "foot", role: "status" }, "Loading…");
  const groups = {};
  for (const x of state.scans) (groups[x.generator || "Not tagged"] ||= []).push(x);
  const avg = Object.entries(groups).map(([g, l]) => [g, Math.round(l.reduce((a, b) => a + b.score, 0) / l.length), l.length]).sort((a, b) => b[1] - a[1]);
  return h("div", { class: "pad" },
    h("p", { class: "muted" }, "Scan apps from different AI tools, tag each scan on the start screen and compare. This is a small sample from this session, not a benchmark of the tools."),
    avg.map(([g, score, n]) => h("div", { class: "barrow" }, h("span", {}, `${g} (${n} scan${n > 1 ? "s" : ""})`),
      h("div", { class: "track" }, h("div", { class: "fill", style: `width:${score}%`, role: "img", "aria-label": `Average score ${score}` })), h("strong", {}, String(score)))),
    h("div", { class: "tablewrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Project", "AI tool", "Score", "Findings", "When"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", {}, state.scans.map((x) => h("tr", {}, h("td", {}, x.project_name), h("td", {}, x.generator || "Not tagged"), h("td", {}, `${x.score} (${x.rating})`), h("td", {}, String(x.findings)), h("td", {}, x.created_at)))))));
}
function endpointsTable(s) {
  const body = s.endpoints.length ? s.endpoints.map((e) => h("tr", {},
    h("td", {}, e.method), h("td", {}, h("code", {}, e.path)),
    h("td", {}, h("span", { class: `badge a-${e.auth_status}` }, AUTH[e.auth_status]), e.public ? h("div", { class: "muted" }, "Public by convention") : null),
    h("td", {}, e.ownership_check), h("td", {}, h("code", {}, `${e.file}:${e.line}`)), h("td", {}, e.notes))) :
    [h("tr", {}, h("td", { colspan: 6 }, "No routes were detected."))];
  return h("div", {}, h("div", { class: "tablewrap" }, h("table", {},
    h("thead", {}, h("tr", {}, ["Method", "Path", "Auth", "Ownership check", "Location", "Notes"].map((t) => h("th", { scope: "col" }, t)))), h("tbody", {}, body))),
    h("div", { class: "foot" }, "Auth is detected from decorators, dependencies and middleware. “Unknown” means a check exists but needs a human to confirm it."));
}

function pathsView(s) {
  ensure("paths", `/scan/${s.scan_id}/attack-paths`);
  if (!state.paths) return h("div", { class: "foot", role: "status" }, "Looking for chains of findings…");
  if (!state.paths.length) return h("div", { class: "pad" }, h("p", {}, "No attack chains were found from these findings."),
    h("p", { class: "muted" }, "Chains are built from combinations of findings. A single finding can still matter on its own."));
  return h("div", { class: "pad" },
    h("p", { class: "muted" }, "Plain-language stories of how findings could combine. They describe what could happen and how to break the chain, not how to attack. A human should judge how likely each one is."),
    state.paths.map((p) => h("div", { class: "card path", style: "margin:12px 0" },
      h("div", { class: "row" }, sevBadge(p.band), h("h3", {}, p.title), h("span", { class: "muted" }, `risk ${p.risk}`)),
      h("ol", {}, p.steps.map((t) => h("li", {}, t))),
      h("div", { class: "sec" }, h("strong", {}, "How to break the chain"), h("ul", { class: "plain" }, p.break_it.map((t) => h("li", {}, t)))),
      h("div", { class: "row" }, h("span", { class: "muted" }, "Findings involved:"),
        p.finding_ids.map((id) => h("button", { class: "link", onclick: () => { state.selected = id; render(); } }, id))))));
}
function historyView(s) {
  ensure("history", "/history?project=" + encodeURIComponent(s.project_name));
  if (!state.history) return h("div", { class: "foot", role: "status" }, "Loading history…");
  const rows = state.history, W = 560, H = 170, pad = 28;
  const chart = rows.length >= 2 ? (() => {
    const x = (i) => pad + (i * (W - 2 * pad)) / (rows.length - 1), y = (v) => H - pad - (v / 100) * (H - 2 * pad);
    const g = svg("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img", id: "trend", "aria-label": `Score trend for ${s.project_name}: ${rows.map((r) => r.score).join(", ")}` });
    g.append(svg("line", { x1: pad, x2: W - pad, y1: y(85), y2: y(85), style: "stroke:var(--line)", "stroke-dasharray": "4 4" }),
      svg("polyline", { points: rows.map((r, i) => `${x(i)},${y(r.score)}`).join(" "), fill: "none", style: "stroke:var(--accent)", "stroke-width": 3 }));
    rows.forEach((r, i) => {
      const c = svg("circle", { cx: x(i), cy: y(r.score), r: 5, style: "fill:var(--accent)" });
      const t = svg("title", {}); t.textContent = `${r.at}: ${r.score}/100`; c.append(t);
      const label = svg("text", { x: x(i), y: y(r.score) - 10, "text-anchor": "middle", "font-size": 12, fill: "currentColor" }); label.textContent = String(r.score);
      g.append(c, label);
    });
    return g;
  })() : h("p", { class: "muted", id: "trend-empty" }, "Scan this project again (for example after fixing things) to see a trend line.");
  return h("div", { class: "pad" },
    h("p", { class: "muted" }, "Score history for this project name, kept across sessions. Only summaries are stored (score, counts, time, AI tag), never code or findings."),
    chart,
    h("div", { class: "tablewrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["When", "Score", "Findings", "AI tool"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", {}, rows.map((r) => h("tr", {}, h("td", {}, r.at), h("td", {}, String(r.score)), h("td", {}, String(r.findings)), h("td", {}, r.generator || "Not tagged")))))),
    h("div", { class: "row", style: "margin-top:12px" },
      h("button", { class: "btn small ghost", id: "clear-history", onclick: clearHistory }, state.confirmClear ? "Click again to erase all history" : "Erase all history")));
}
function diffBlock(patch) {
  const pre = h("pre", { class: "diff", id: "diff" });
  for (const line of patch.split("\n")) {
    const cls = line.startsWith("+++") || line.startsWith("---") || line.startsWith("@@") ? "meta" : line.startsWith("+") ? "add" : line.startsWith("-") ? "del" : "";
    pre.append(h("span", { class: cls }, line + "\n"));
  }
  return pre;
}
function baselineSection(f) {
  const reason = h("input", { type: "text", id: "accept-reason", value: state.acceptReason, maxlength: 200, placeholder: "Why is this acceptable? (optional)", "aria-label": "Reason for accepting this risk",
    oninput: (e) => { state.acceptReason = e.target.value; } });
  return section("Accepted risk (baseline)",
    f.suppressed ? h("div", { class: "row" }, h("span", { class: "badge v-rejected" }, "Accepted: listed but not counted"),
      h("button", { class: "btn small ghost", id: "unaccept", onclick: () => patch(f, { baseline: false }) }, "Remove from baseline")) :
      h("div", { class: "row" }, reason, h("button", { class: "btn small ghost", id: "accept-risk", onclick: () => { const r = state.acceptReason; state.acceptReason = ""; patch(f, { baseline: true, baseline_reason: r }); } }, "Accept risk")),
    h("span", { class: "muted" }, "Accepted findings stay visible but stop lowering the score. Download the baseline to keep these decisions for the next scan."));
}
function hindiBlock(f) {
  ensure("hi", "/i18n/hi");
  const H = state.hi && state.hi[f.check_id];
  if (!H) return null;
  const on = !!state.showHi[f.check_id];
  return section("हिन्दी", h("div", { class: "row" }, h("button", { class: "btn small ghost", id: "hi-toggle", onclick: () => { state.showHi[f.check_id] = !on; render(); } }, on ? "Hide Hindi" : "हिन्दी में पढ़ें")),
    on ? h("div", { class: "hi", lang: "hi", id: "hi-text" }, h("p", {}, H.explanation), h("p", {}, h("strong", {}, "याद रखने का नियम: "), H.rule)) : null,
    on ? h("span", { class: "muted" }, "Built-in text written for each check type, so it is the same for every finding of this kind.") : null);
}
function askBlock(f) {
  const a = state.asks[f.id] || {};
  const q = h("input", { type: "text", id: "ask-q", value: a.q || "", maxlength: 300, placeholder: "Ask about this finding, e.g. why is this dangerous?", "aria-label": "Question about this finding",
    onkeydown: (e) => { if (e.key === "Enter" && q.value.trim().length >= 3) askFinding(f, q.value.trim()); } });
  return section("Ask about this finding",
    h("div", { class: "row" }, q, h("button", { class: "btn small", id: "ask-btn", disabled: !!a.busy, onclick: () => q.value.trim().length >= 3 && askFinding(f, q.value.trim()) }, a.busy ? "Asking…" : "Ask")),
    a.a ? h("p", { id: "ask-answer" }, a.a) : null,
    a.err ? h("p", { class: "error", id: "ask-error", role: "alert" }, a.err) : null,
    h("span", { class: "muted" }, "Uses Gemini and sends only this finding's masked snippet. It can be wrong; check the built-in explanation too."));
}

/* ---------- finding drawer ---------- */
function learnBlock(f) {
  ensure("lessons", "/lessons");
  const L = state.lessons && state.lessons[f.check_id];
  if (!L) return null;
  const ans = state.quiz[f.check_id] || {};
  return h("details", { class: "learn", open: state.learnOpen[f.check_id] ? true : null, ontoggle: (e) => { state.learnOpen[f.check_id] = e.target.open; } },
    h("summary", {}, "Learn: why AI makes this mistake"),
    h("p", {}, L.why), h("p", {}, h("strong", {}, "Rule to remember: "), L.rule),
    L.quiz.map((q, qi) => h("div", { class: "quiz" }, h("strong", {}, `Quick quiz ${qi + 1}. ${q.q}`),
      h("div", { class: "opts" }, q.options.map((o, oi) => h("button", { class: "btn small ghost opt" + (ans[qi] === oi ? (oi === q.answer ? " right" : " wrong") : ""),
        disabled: ans[qi] !== undefined, onclick: () => { (state.quiz[f.check_id] ||= {})[qi] = oi; state.learnOpen[f.check_id] = true; render(); } }, o))),
      ans[qi] !== undefined ? h("p", { class: "muted quiz-result" }, (ans[qi] === q.answer ? "Correct. " : "Not quite. ") + q.explain) : null)));
}
function drawer(f) {
  const close = () => { state.selected = null; render(); };
  const copyBtn = (text, label, caption) => h("button", { class: "btn small ghost", onclick: () => copy(text, label) }, state.copied === label ? "Copied" : caption);
  const sel = h("select", { id: "verdict", "aria-label": "Set verdict" },
    Object.entries(VERDICTS).map(([v, t]) => h("option", { value: v, selected: v === f.verdict ? true : null }, t)));
  const st = h("select", { id: "status", "aria-label": "Set status" }, Object.entries(STATUS).map(([v, t]) => h("option", { value: v, selected: v === f.status ? true : null }, t)));
  const owner = h("input", { type: "text", id: "owner", value: f.owner, maxlength: 30, placeholder: "Assigned to", "aria-label": "Assigned to" });
  const repo = state.scan.source_repo;
  const issueUrl = repo ? `https://github.com/${repo}/issues/new?title=${encodeURIComponent(f.issue_title)}&body=${encodeURIComponent(f.issue_body.slice(0, 5500))}` : null;
  return h("div", { class: "overlay", onclick: (e) => { if (e.target === e.currentTarget) close(); } },
    h("aside", { class: "drawer", role: "dialog", "aria-modal": "true", "aria-label": `Finding ${f.id}` },
      h("div", { class: "drawer-head" },
        h("div", {}, h("div", { class: "muted" }, `${f.id} · ${f.check_id}`), h("h2", {}, f.title)),
        h("button", { class: "btn ghost", id: "close-drawer", onclick: close }, "Close")),
      h("div", { class: "badges" }, sevBadge(f.band), verdictBadge(f.verdict), h("span", { class: "muted" }, f.owasp_category)),
      h("code", {}, `${f.file}${f.line ? ":" + f.line : ""}`),
      section("Evidence (secrets masked)", h("pre", { class: "ev" }, f.evidence)),
      f.verdict_reason ? section("Why this verdict", h("p", {}, f.verdict_reason)) : null,
      section(f.ai_enriched ? "Explanation (Gemini)" : "Explanation (built-in)", h("p", {}, f.explanation)),
      section("How the severity was set", h("p", {}, `Severity ${f.severity} × confidence ${f.confidence} = risk ${f.risk} → ${f.band}`)),
      section("Suggested fix",
        h("div", { class: "row" }, h("strong", {}, "Before")), h("pre", { class: "before" }, f.fix.before),
        h("div", { class: "row" }, h("strong", {}, "After"), copyBtn(f.fix.after, "after", "Copy")), h("pre", { class: "after" }, f.fix.after),
        f.fix.steps.length ? h("ol", {}, f.fix.steps.map((t) => h("li", {}, t))) : null),
      f.patch ? section("Automatic fix (a patch to review, or apply with .bak backup)", diffBlock(f.patch),
        h("div", { class: "row" },
          copyBtn(f.patch, "patch", "Copy patch"),
          state.scan.source_path && f.status !== "fixed" ? h("button", { class: "btn small primary", id: "apply-fix-btn", onclick: () => applyFix(f) }, "⚡ Apply Fix (with .bak backup)") : null,
          state.scan.source_path && f.status === "fixed" ? h("button", { class: "btn small ghost", id: "undo-fix-btn", onclick: () => undoFix(f) }, "↩️ Undo Fix (Restore .bak)") : null)) :
        section("Automatic fix",
          state.scan.source_path && f.fix && f.fix.before && f.fix.after && f.status !== "fixed"
            ? h("div", { class: "row" }, h("button", { class: "btn small primary", id: "apply-fix-btn", onclick: () => applyFix(f) }, "⚡ Apply Fix (with .bak backup)"))
            : state.scan.source_path && f.status === "fixed"
              ? h("div", { class: "row" }, h("button", { class: "btn small ghost", id: "undo-fix-btn", onclick: () => undoFix(f) }, "↩️ Undo Fix (Restore .bak)"))
              : h("p", { class: "muted", id: "no-patch" }, "No safe automatic change exists for this finding. Use the suggested fix above.")),
      section("Use your AI assistant or your team",
        h("div", { class: "row" },
          copyBtn(f.fix_prompt, "prompt", "Copy fix prompt for my AI tool"),
          copyBtn(`${f.issue_title}\n\n${f.issue_body}`, "issue", "Copy as GitHub issue"),
          issueUrl ? h("a", { class: "btn small ghost", id: "open-issue", href: issueUrl, target: "_blank", rel: "noopener noreferrer" }, "Open issue on GitHub") : null)),
      section("Track it", h("div", { class: "row" }, st, owner, h("button", { class: "btn small", id: "save-track", onclick: () => patch(f, { status: st.value, owner: owner.value }) }, "Save"))),
      section("Human review",
        h("div", { class: "row" }, sel, h("button", { class: "btn small", onclick: () => patch(f, { verdict: sel.value }) }, "Save verdict"),
          h("button", { class: "btn small", onclick: () => patch(f, { reviewed: !f.reviewed }) }, f.reviewed ? "Unmark reviewed" : "Mark reviewed")),
        h("span", { class: "muted" }, "Your verdict overrides the tool and the AI, and the score updates.")),
      baselineSection(f), hindiBlock(f), askBlock(f),
      learnBlock(f),
      h("div", { class: "notice" }, h("strong", {}, "Human review recommended. "), "Suggestions can be wrong. Check any fix before applying it.")));
}
function shareModal() {
  const sh = state.share, close = () => { state.shareOpen = false; render(); };
  return h("div", { class: "overlay center", onclick: (e) => { if (e.target === e.currentTarget) close(); } },
    h("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-label": "Share report" },
      h("h2", {}, "Share this report"),
      h("p", { class: "muted" }, "Read-only, secrets masked, expires automatically."),
      h("input", { type: "text", readonly: true, id: "share-url", value: sh.url, "aria-label": "Share link", onfocus: (e) => e.target.select() }),
      h("div", { class: "row" }, h("button", { class: "btn small", onclick: () => copy(sh.url, "link") }, state.copied === "link" ? "Copied" : "Copy link"),
        h("span", { class: "muted", id: "share-exp" }, `Expires ${sh.expires_at}`)),
      h("img", { class: "qr", src: `/shared/${sh.token}/qr.svg`, alt: "QR code for the share link", width: 200, height: 200 }),
      h("p", { class: "notice" }, "Anyone with this link can read the masked report until it expires. A phone can open it only if it can reach this computer (same Wi-Fi, and the server started with --host 0.0.0.0). Otherwise use Export HTML."),
      h("div", { class: "row" }, h("button", { class: "btn ghost", id: "revoke", onclick: revokeShare }, "Revoke link now"),
        h("button", { class: "btn primary", id: "close-share", onclick: close }, "Done"))));
}
function rulesView() {
  ensure("rules", "/rules"); ensure("bench", "/benchmark");
  const b = state.bench;
  return h("div", { class: "wrap" },
    h("h1", { style: "font-size:30px;margin-bottom:6px" }, "Rules & benchmark"),
    h("p", { class: "muted" }, "Every check, with a vulnerable and a safe example, plus measured results on the bundled demo apps."),
    b ? h("div", { class: "card", id: "benchmark", style: "margin:16px 0" },
      h("h2", {}, "Measured on the demo apps"),
      h("p", { id: "bench-summary" }, `Detected ${b.detected} of ${b.planted} planted flaws in TaskBoard (${b.recall_percent}%). The patched version has ${b.false_alarms_on_fixed} false alarms. Scores: ${b.vulnerable_score} before, ${b.fixed_score} after.`),
      h("p", { class: "muted" }, b.note),
      h("details", {}, h("summary", {}, "Show each planted flaw"),
        h("ul", { class: "plain" }, b.rows.map((r) => h("li", {}, `${r.detected ? "✔ found" : "✘ missed"}: ${r.check} in ${r.file} (${r.contains})`))))) :
      h("p", { class: "muted", role: "status" }, "Running the benchmark…"),
    h("div", { class: "rule-grid" }, (state.rules || []).map((r) => h("div", { class: "card rule", id: `rule-${r.id}` },
      h("div", { class: "row" }, h("strong", {}, `${r.id} · ${r.title}`), h("span", { class: "chip" }, `severity ${r.severity}`), h("span", { class: "chip" }, r.kind)),
      h("p", { class: "muted" }, `${r.owasp}. ${r.explanation}`),
      h("div", { class: "sec" }, h("strong", {}, "Vulnerable"), h("pre", { class: "before" }, r.vulnerable)),
      h("div", { class: "sec" }, h("strong", {}, "Safe"), h("pre", { class: "after" }, r.safe))))));
}
function modal() {
  const close = () => { state.modal = false; render(); };
  return h("div", { class: "overlay center", onclick: (e) => { if (e.target === e.currentTarget) close(); } },
    h("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-label": "How the score works" },
      h("h2", {}, "How is this scored?"),
      h("p", { id: "formula" }, state.scan.formula),
      h("p", { class: "muted" }, "Every number is shown so you can check the work. Findings you reject as false positives stop counting."),
      h("button", { class: "btn primary", id: "close-modal", onclick: close }, "Got it")));
}

/* ---------- render ---------- */
function render() {
  const y = window.scrollY;
  if (state.view === "rules") {
    root.replaceChildren(topBar(), rulesView());
    window.scrollTo(0, y);
    return;
  }
  root.replaceChildren(topBar(), state.scan ? dashboard() : startView());
  const f = state.selected && findingById(state.selected);
  if (f) root.append(drawer(f));
  if (state.modal && state.scan) root.append(modal());
  if (state.shareOpen && state.share) root.append(shareModal());
  window.scrollTo(0, y);
  const focus = state.shareOpen ? "close-share" : state.modal ? "close-modal" : f ? "close-drawer" : null;
  if (focus && !document.activeElement.closest?.(".drawer, .modal")) { const el = document.getElementById(focus); if (el) el.focus(); }
}
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  if (state.shareOpen) state.shareOpen = false; else if (state.modal) state.modal = false; else if (state.selected) state.selected = null; else return;
  render();
});
applyTheme();
(async function init() {
  try { state.health = await api("/health"); } catch (_) { state.error = "Cannot reach the VibeAudit API. Is the server running?"; }
  render();
})();
