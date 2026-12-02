import { JSDOM } from "jsdom";
import fs from "node:fs";
const BASE = process.argv[2], MODE = process.argv[3] || "main";
let passed = 0;
const ok = (cond, msg) => { if (!cond) { console.error("FAIL:", msg); process.exit(1); } passed++; console.log("PASS:", msg); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const dom = await JSDOM.fromURL(BASE + "/", { runScripts: "dangerously", resources: "usable", pretendToBeVisual: true,
  beforeParse(w) {
    w.fetch = (u, o) => fetch(new URL(u, BASE), o);
    w.FormData = FormData; w.Blob = Blob; w.File = File; w.scrollTo = () => {};
    Object.defineProperty(w.navigator, "clipboard", { value: { writeText: async (t) => { w.__copied = t; } } });
  } });
const w = dom.window, d = w.document, $ = (s) => d.querySelector(s), $$ = (s) => [...d.querySelectorAll(s)];
const waitFor = async (fn, what, ms = 15000) => { const t = Date.now(); while (Date.now() - t < ms) { try { const v = fn(); if (v) return v; } catch (_) {} await sleep(50); } console.error("TIMEOUT waiting for", what); process.exit(1); };
const byText = (sel, txt) => $$(sel).find((e) => e.textContent.includes(txt));
const click = (el) => el.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
const setChecked = (el, v) => { el.checked = v; el.dispatchEvent(new w.Event("change", { bubbles: true })); };
const score = () => Number($("svg[role=img]").getAttribute("aria-label").match(/score (\d+)/)[1]);

await waitFor(() => $("h1") && $("h1").textContent.includes("Audit an AI-generated app"), "start screen");
ok(true, "start screen renders");
ok($(".bar").textContent.includes("Gemini"), "health chip shows Gemini status");
ok(byText("button", "Start scan").disabled, "Start scan is disabled before consent and file");

if (MODE === "main") {
  click(byText("button", "Use the vulnerable demo"));
  await waitFor(() => $(".drop strong").textContent.includes("taskboard.zip"), "demo file selected");
  ok(byText("button", "Start scan").disabled, "still disabled without consent");
  setChecked($("#consent"), true);
  ok(!byText("button", "Start scan").disabled, "enabled after consent + file");
  click(byText("button", "Start scan"));
  await waitFor(() => $(".score"), "dashboard");
  const s1 = score();
  ok(s1 >= 5 && s1 <= 40, `vulnerable demo scores low (${s1}/100)`);
  ok($$("tbody tr").length >= 15, `findings table has ${$$("tbody tr").length} rows`);
  ok(!d.body.textContent.includes("9f3a7c1d5e8b") && !d.body.textContent.includes("hunter2pass") && !d.body.textContent.includes("admin123"), "no raw secrets anywhere in the page");

  click(byText("button.link", "Hardcoded secret"));
  await waitFor(() => $(".drawer"), "drawer opens");
  ok($("pre.ev").textContent.includes("••••"), "evidence is masked in the drawer");
  ok($(".drawer").textContent.includes("Human review recommended"), "human review notice shown");
  ok($(".drawer").textContent.includes("Explanation (built-in)"), "built-in explanation used without Gemini");
  click(byText(".drawer button", "Copy"));
  await waitFor(() => w.__copied, "copy fix to clipboard");
  ok(w.__copied.includes("os.environ"), "copy button copies the fixed code");
  $("#verdict").value = "rejected"; click(byText(".drawer button", "Save verdict"));
  await waitFor(() => score() > s1, "score updates after human verdict");
  ok(true, `rejecting a finding raises the score (${s1} -> ${score()})`);
  click(byText(".drawer button", "Mark reviewed"));
  await waitFor(() => byText(".drawer button", "Unmark reviewed"), "mark reviewed");
  ok(true, "mark reviewed works");
  d.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  await waitFor(() => !$(".drawer"), "Escape closes drawer");
  ok(true, "Escape closes the drawer");

  click(byText("button.count", "Critical"));
  await waitFor(() => $$("tbody tr").every((r) => r.textContent.includes("Critical") || r.textContent.includes("No findings")), "severity filter");
  ok(true, "severity filter works");
  click(byText("button", "Clear filter"));

  click(byText("button.tab", "Endpoints"));
  await waitFor(() => byText("td", "/admin/users"), "endpoints tab");
  const row = byText("tr", "/admin/users");
  ok(row.textContent.includes("Unprotected"), "/admin/users is shown as Unprotected");
  ok(byText("tr", "/health").textContent.includes("Public by convention"), "/health is marked public");

  click(byText("button.link", "How is this scored"));
  await waitFor(() => $("#formula"), "score modal");
  ok($("#formula").textContent.includes("risk = severity"), "formula is visible in the UI");
  d.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  await waitFor(() => !$("#formula"), "modal closes");

  click(byText("button", "Re-scan with demo fix"));
  await waitFor(() => $(".banner.good"), "comparison banner");
  ok(score() >= 85, `patched demo scores high (${score()}/100)`);
  ok(/Re-scan: \d+ → 100/.test($(".banner.good").textContent), "before/after banner: " + $(".banner.good").textContent.trim().slice(0, 60));
  const hrefs = $$("a.btn").map((a) => a.getAttribute("href")).filter((h) => /^\/report\/.*format=(html|md)\b/.test(h));
  ok(hrefs.length === 2, "export links present");
  const md = await (await fetch(BASE + hrefs[1])).text();
  ok(md.includes("# VibeAudit report: taskboard_fixed") || md.includes("# VibeAudit report"), "Markdown export downloads");

  click(byText("button", "New scan"));
  await waitFor(() => $("h1") && $("h1").textContent.includes("Audit an AI-generated app"), "back to start");
  ok(true, "New scan returns to the start screen");

  // error path: remote live URL must be refused by the server and shown to the user
  $("#live").value = "http://example.com"; $("#live").dispatchEvent(new w.Event("input", { bubbles: true }));
  click(byText("button", "Use the vulnerable demo"));
  await waitFor(() => $(".drop strong").textContent.includes("taskboard.zip"), "demo again");
  setChecked($("#consent"), true); click(byText("button", "Start scan"));
  await waitFor(() => $(".error"), "error shown");
  ok($(".error").textContent.includes("localhost"), "remote live URL refused, message shown: " + $(".error").textContent.slice(0, 50));

  // XSS: hostile code in the scanned project must be displayed as text, never executed or parsed as HTML
  $("#live").value = ""; $("#live").dispatchEvent(new w.Event("input", { bubbles: true }));
  const evil = new File([fs.readFileSync(new URL("./evil.zip", import.meta.url))], "evil.zip", { type: "application/zip" });
  Object.defineProperty($("#zip"), "files", { value: [evil] });
  $("#zip").dispatchEvent(new w.Event("change", { bubbles: true }));
  await waitFor(() => $(".drop strong").textContent.includes("evil.zip"), "evil zip selected");
  setChecked($("#consent"), true); click(byText("button", "Start scan"));
  await waitFor(() => $(".score"), "evil dashboard");
  click(byText("button.link", "Dangerous function"));
  await waitFor(() => $("pre.ev"), "evil drawer");
  ok($("pre.ev").textContent.includes("<img src=x onerror"), "hostile snippet shown as literal text");
  ok($$("img").length === 0 && w.__pwned === undefined, "no injected <img> element and no script executed (XSS-safe)");
} else if (MODE === "features") {
  const fetchText = async (path, opt) => { const r = await fetch(BASE + path, opt); return { status: r.status, text: await r.text(), type: r.headers.get("content-type") || "" }; };
  $("#gen").value = "Gemini"; $("#gen").dispatchEvent(new w.Event("change", { bubbles: true }));
  ok($("#nav-rules") && $$("a").some((a) => a.getAttribute("href") === "/starter-pack.zip"), "nav has Rules & benchmark and the starter pack link");
  click(byText("button", "Use the vulnerable demo"));
  await waitFor(() => $(".drop strong").textContent.includes("taskboard.zip"), "demo selected");
  ok($("#gen").value === "Gemini", "AI-tool tag is kept");
  setChecked($("#consent"), true); click(byText("button", "Start scan"));
  await waitFor(() => $(".score"), "dashboard");
  ok($("#sr-summary").textContent.includes("security score"), "screen-reader summary is present");
  ok(d.body.textContent.includes("written by Gemini"), "scan is tagged with the AI tool");
  ok(!!byText("td", "Open"), "status column shows Open");
  ok(byText("button", "Read aloud (not supported") && $("#speak-btn").disabled, "read-aloud is disabled when the browser has no speech support");
  ok(d.body.textContent.includes("Scans stay in memory for one hour"), "retention notice is shown");

  click(byText("button.link", "SQL injection risk"));
  await waitFor(() => $(".drawer"), "drawer");
  click(byText(".drawer button", "Copy fix prompt")); await waitFor(() => w.__copied && w.__copied.includes("Fix the security issue"), "fix prompt copied");
  ok(w.__copied.includes("parameterized") && !w.__copied.includes("hunter2pass"), "fix prompt is useful and masked");
  click(byText(".drawer button", "Copy as GitHub issue")); await waitFor(() => w.__copied.startsWith("[Security]"), "issue copied");
  ok(!$("#open-issue"), "no GitHub issue link for a ZIP scan");
  $("#status").value = "in_progress"; $("#owner").value = "Asha"; click($("#save-track"));
  await waitFor(() => byText("td", "In progress"), "status saved");
  ok(byText("td", "In progress").textContent.includes("Asha"), "status and owner shown in the table");
  await waitFor(() => $(".learn"), "lesson loads");
  click(byText(".learn button", "execute(sql, (name,))"));
  await waitFor(() => $(".quiz-result"), "quiz answered");
  ok($(".quiz-result").textContent.startsWith("Correct."), "quiz marks the right answer");
  click(byText(".learn button", "Makes queries faster"));
  await waitFor(() => $$(".quiz-result").length === 2, "second answer");
  ok($$(".quiz-result")[1].textContent.startsWith("Not quite."), "quiz explains a wrong answer");
  d.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  await waitFor(() => !$(".drawer"), "drawer closed");

  click($("#tab-plan"));
  await waitFor(() => $$("tbody tr").length >= 5 && $("#whatif"), "fix plan");
  ok($("#whatif").textContent.includes("Score now"), "fix plan shows the current score");
  const first = $(".pick"); first.checked = true; first.dispatchEvent(new w.Event("change", { bubbles: true }));
  await waitFor(() => $("#whatif").textContent.includes("If you fix the ticked items"), "what-if");
  ok(/→ \d+ \(\+\d+\)/.test($("#whatif").textContent), "what-if shows a projected score: " + $("#whatif").textContent.trim().slice(0, 70));

  click($("#tab-coverage"));
  await waitFor(() => $("#owasp-table") && $$("#owasp-table tbody tr").length === 10, "coverage tab");
  ok(byText("#owasp-table tr", "A09").textContent.includes("Not checked"), "OWASP map admits what is not covered");
  ok(d.body.textContent.includes("Flask (routes analysed)") && d.body.textContent.includes("Languages: Python"), "coverage summary lists languages and frameworks");

  click($("#tab-compare"));
  await waitFor(() => d.body.textContent.includes("Gemini (1 scan)"), "compare tab");
  ok(true, "compare tab groups scans by AI tool");

  click($("#share-btn"));
  await waitFor(() => $("#share-url"), "share modal");
  const link = new URL($("#share-url").value);
  ok(link.pathname.startsWith("/shared/") && $("img.qr").getAttribute("src").endsWith("/qr.svg"), "share link and QR are shown");
  const shared = await fetchText(link.pathname);
  ok(shared.status === 200 && shared.text.includes("VibeAudit report") && !shared.text.includes("hunter2pass"), "shared page is readable and masked");
  const qr = await fetchText($("img.qr").getAttribute("src"));
  ok(qr.status === 200 && qr.type.includes("svg"), "QR image is served");
  click($("#revoke"));
  await waitFor(() => !$("#share-url"), "revoked");
  ok((await fetchText(link.pathname)).status === 404, "revoked link stops working");

  const rf = await fetchText($("#rules-file").getAttribute("href"));
  ok(rf.status === 200 && rf.text.includes("Mistakes found in this project") && !rf.text.includes("hunter2pass"), "AGENTS.md rules file is generated from the scan");
  const bd = await fetchText($("#badge-file").getAttribute("href"));
  ok(bd.status === 200 && bd.type.includes("svg") && bd.text.includes("/100"), "score badge downloads");

  w.speechSynthesis = { cancel() {}, speak(u) { w.__spoken = u.text; } }; w.SpeechSynthesisUtterance = function (t) { this.text = t; };
  click($("#tab-findings")); await waitFor(() => !$("#speak-btn").disabled, "speech enabled");
  click($("#speak-btn")); ok(w.__spoken && w.__spoken.includes("security score"), "read-aloud speaks the summary");

  click(byText("button", "Re-scan with demo fix"));
  await waitFor(() => $(".banner.good"), "rescan");
  const chips = $$(".award").map((c) => c.textContent).join("|");
  ok(chips.includes("Clean scan") && chips.includes("Secrets safe") && /Score \+\d+/.test(chips), "award badges appear after the fix: " + chips);
  click($("#tab-compare")); await waitFor(() => d.body.textContent.includes("Gemini (2 scans)"), "compare 2");
  ok(true, "re-scan keeps the AI-tool tag and compare shows 2 scans");

  click($("#nav-rules"));
  await waitFor(() => $("#bench-summary") && $$(".rule").length >= 23, "rules view");
  ok($("#bench-summary").textContent.match(/Detected (\d+) of \1 planted/) && $("#bench-summary").textContent.includes("0 false alarms"), "benchmark numbers: " + $("#bench-summary").textContent.slice(0, 60));
  click($("#nav-rules")); await waitFor(() => $(".score"), "back to dashboard");
  ok(true, "back to the scanner keeps the scan");

  const sid = $("#rules-file").getAttribute("href").split("/")[2];
  click($("#delete-scan")); ok($("#delete-scan").textContent.includes("Click again"), "delete needs a second click");
  click($("#delete-scan"));
  await waitFor(() => $(".banner.good") && $(".banner.good").textContent.includes("Scan deleted"), "deleted");
  ok((await fetchText(`/scan/${sid}`)).status === 404, "deleted scan is gone from the server");
  const pack = await fetch(BASE + "/starter-pack.zip");
  ok(pack.status === 200 && (await pack.arrayBuffer()).byteLength > 1000, "starter pack downloads");
} else if (MODE === "v3") {
  const fetchRaw = async (path) => { const r = await fetch(BASE + path); return { status: r.status, bytes: Buffer.from(await r.arrayBuffer()), type: r.headers.get("content-type") || "" }; };
  // --- dark mode toggle
  const before = $("#theme-toggle").textContent;
  click($("#theme-toggle"));
  ok(d.documentElement.dataset.theme === "dark" && $("#theme-toggle").textContent !== before, "dark mode toggle switches the theme");
  click($("#theme-toggle")); ok(d.documentElement.dataset.theme === "light", "and switches back");

  // --- paste code instead of a ZIP
  $("#paste").value = "from flask import Flask\napp = Flask(__name__)\nresult = eval(user_text)\napp.run(debug=True)\n";
  $("#paste").dispatchEvent(new w.Event("input", { bubbles: true }));
  ok(byText("button", "Start scan").disabled, "pasted code alone does not start a scan (consent still needed)");
  setChecked($("#consent"), true);
  ok(!byText("button", "Start scan").disabled, "Start enables with pasted code and consent");
  click(byText("button", "Start scan"));
  await waitFor(() => $(".score"), "paste dashboard");
  ok(byText("button.link", "Debug mode") && byText("button.link", "Dangerous function"), "pasted code is scanned (eval and debug mode found)");

  // --- auto-fix patch viewer
  ok(!!$("#patch-file") && $("#patch-file").getAttribute("href").endsWith("/patch"), "Download safe fixes (.patch) link appears");
  click(byText("button.link", "Debug mode"));
  await waitFor(() => $("#diff"), "diff block");
  ok($$("#diff .add").some((x) => x.textContent.includes('os.environ.get("FLASK_DEBUG")')) && $$("#diff .del").length >= 1, "drawer shows a coloured diff for the safe fix");
  click(byText(".drawer button", "Copy patch")); await waitFor(() => w.__copied && w.__copied.startsWith("--- a/app.py"), "patch copied");
  ok(true, "Copy patch copies a unified diff");
  const whole = await fetchRaw($("#patch-file").getAttribute("href"));
  ok(whole.status === 200 && whole.bytes.toString().includes("+++ b/app.py"), "combined patch downloads");

  // --- Hindi, Ask, accepted risk (baseline)
  await waitFor(() => $("#hi-toggle"), "hindi toggle");
  click($("#hi-toggle")); await waitFor(() => $("#hi-text"), "hindi text");
  ok($("#hi-text").getAttribute("lang") === "hi" && /[\u0900-\u097f]/.test($("#hi-text").textContent), "Hindi explanation shows with lang=hi");
  $("#ask-q").value = "Why is this dangerous?"; click($("#ask-btn"));
  await waitFor(() => $("#ask-error"), "ask error");
  ok($("#ask-error").textContent.includes("not configured"), "Ask explains that Gemini is not configured instead of failing silently");
  const s0 = score();
  $("#accept-reason").value = "local development only"; $("#accept-reason").dispatchEvent(new w.Event("input", { bubbles: true }));
  click($("#accept-risk")); await waitFor(() => $("#unaccept"), "accepted");
  ok(d.body.textContent.includes("Accepted: listed but not counted") && score() > s0, `accepting a risk keeps it listed but raises the score (${s0} -> ${score()})`);
  click($("#unaccept")); await waitFor(() => $("#accept-risk"), "un-accepted");
  ok(score() === s0, "removing it from the baseline restores the score");
  d.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  await waitFor(() => !$(".drawer"), "closed");

  // --- attack paths
  click($("#tab-paths")); await waitFor(() => $$(".card.path").length >= 1, "attack paths");
  ok(d.body.textContent.includes("How to break the chain") && d.body.textContent.includes("User text can run as code"), "attack path explains the chain and how to break it");

  // --- exports: PDF and SARIF
  const pdf = await fetchRaw($("#pdf-file").getAttribute("href"));
  ok(pdf.status === 200 && pdf.bytes.subarray(0, 4).toString() === "%PDF", "Export PDF downloads a real PDF");
  const sarif = await fetchRaw($("#sarif-file").getAttribute("href"));
  ok(JSON.parse(sarif.bytes.toString()).version === "2.1.0", "Export SARIF downloads valid SARIF");

  // --- history trend after a re-scan
  click($("#tab-history")); await waitFor(() => $("#trend-empty"), "history (one scan)");
  ok(true, "history says to scan again for a trend when there is only one scan");
  click(byText("button", "Re-scan with demo fix")); await waitFor(() => $(".banner.good"), "rescan done");
  click($("#tab-history")); await waitFor(() => $("#trend"), "trend chart");
  ok($("#trend polyline") && $$("#trend circle").length === 2, "trend chart draws one point per scan");
  click($("#clear-history")); ok($("#clear-history").textContent.includes("Click again"), "erasing history needs a second click");
  click($("#clear-history")); await waitFor(() => $("#trend-empty"), "history cleared");
  ok(true, "history can be erased");

  // --- re-scan from GitHub rejects non-GitHub links with a clear message
  $("#rescan-repo").value = "https://evil.com/a/b"; $("#rescan-repo").dispatchEvent(new w.Event("input", { bubbles: true }));
  click($("#rescan-gh")); await waitFor(() => $(".error"), "rescan error");
  ok($(".error").textContent.includes("github.com"), "re-scan from GitHub refuses other hosts");
} else if (MODE === "github") {
  // needs internet: the server downloads a real public repo from GitHub
  ok(!!$("#repo"), "GitHub URL field is present");
  setChecked($("#consent"), true);
  ok(byText("button", "Start scan").disabled, "Start stays disabled until a ZIP or repo URL is given");
  $("#repo").value = "https://github.com/miguelgrinberg/microblog"; $("#repo").dispatchEvent(new w.Event("input", { bubbles: true }));
  ok(!byText("button", "Start scan").disabled, "Start enables once a repo URL is typed");
  click(byText("button", "Start scan"));
  await waitFor(() => $(".score"), "github dashboard", 60000);
  ok(d.body.textContent.includes("Source: github.com/miguelgrinberg/microblog"), "dashboard notes the GitHub source");
  ok($("h1").textContent === "microblog" && $$("tbody tr").length > 5, `repo scanned: ${$$("tbody tr").length} findings, score ${score()}`);
  click($$("tbody button.link")[0]);
  await waitFor(() => $("#open-issue"), "issue link for GitHub scans");
  const href = $("#open-issue").getAttribute("href");
  ok(href.startsWith("https://github.com/miguelgrinberg/microblog/issues/new?title=") && $("#open-issue").getAttribute("rel").includes("noopener"), "GitHub scans get an 'Open issue on GitHub' link");
  d.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  click(byText("button", "New scan"));
  await waitFor(() => $("#repo"), "start screen again");
  $("#repo").value = "https://evil.com/a/b"; $("#repo").dispatchEvent(new w.Event("input", { bubbles: true }));
  setChecked($("#consent"), true); click(byText("button", "Start scan"));
  await waitFor(() => $(".error"), "bad URL error");
  ok($(".error").textContent.includes("github.com"), "non-GitHub URL is refused with a helpful message");
} else {
  // MODE=ai: server has a (fake, unreachable) Gemini key, so the polling + graceful fallback path is exercised
  ok($("#ai") && !$("#ai").disabled && $("#ai").checked, "AI checkbox enabled and on by default when a key is configured");
  click(byText("button", "Use the vulnerable demo"));
  await waitFor(() => $(".drop strong").textContent.includes("taskboard.zip"), "demo file selected");
  setChecked($("#consent"), true); click(byText("button", "Start scan"));
  await waitFor(() => $(".banner") && $(".banner").textContent.includes("Gemini is writing explanations"), "enriching banner");
  ok(true, "UI shows 'Gemini is writing explanations' while results are already usable");
  ok($$("tbody tr").length >= 15, "findings are visible immediately, before AI finishes");
  await waitFor(() => !d.body.textContent.includes("Gemini is writing explanations"), "polling finishes", 40000);
  ok(true, "UI polled until the AI step finished");
  click(byText("button.link", "Hardcoded secret"));
  await waitFor(() => $(".drawer"), "drawer");
  ok($(".drawer").textContent.includes("Explanation (built-in)"), "falls back to built-in explanation when Gemini is unreachable");
}
console.log(`\nALL ${passed} CHECKS PASSED (${MODE})`);
process.exit(0);
