<div align="center">
  <img src="frontend/assets/rakshak_full.png" alt="RakshakAI Logo" width="260" />

  <h1>RakshakAI — DevSecOps Alert Noise Reduction &amp; Automated Vulnerability Patching</h1>

  <p>
    <a href="https://github.com/Adhyyan6712/RakshakAI"><img src="https://img.shields.io/badge/GitHub-Adhyyan6712%2FRakshakAI-E5A93C?logo=github&style=flat-square" alt="GitHub Repo"></a>
    <img src="https://img.shields.io/badge/Tests-163%2F163%20Passed-F59E0B?style=flat-square" alt="Tests Passing">
    <img src="https://img.shields.io/badge/AI-Gemini%203.5%20Flash--Lite%20(5--in--1)-F97316?logo=google&style=flat-square" alt="Gemini AI">
    <img src="https://img.shields.io/badge/Checks-23%20OWASP%20Rules-EF4444?style=flat-square" alt="23 Security Checks">
  </p>

  <p>
    <strong>RakshakAI</strong> is a local-first, privacy-preserving DevSecOps security intelligence cockpit that scans web application codebases, filters false-positive alert noise (including test/mock files), models multi-step attack chains, and generates contextual security patches.
  </p>
</div>

---

## ✨ Key Capabilities

| Area | What RakshakAI Does |
| :--- | :--- |
| **Multi-Source Ingestion** | Scan **local folder paths**, **browser folder uploads**, **`.zip` archives**, **public GitHub URLs**, or **pasted code snippets** — code is analyzed in-memory as text and **never executed**. |
| **23 Deterministic Checks (`C1`–`C23`)** | Detects hardcoded secrets (`C1`), SQL injection (`C2`), XSS (`C3`), weak password hashing (`C4`), dangerous functions (`C5`), debug mode (`C6`), insecure cookies (`C7`), missing input validation (`C8`), unprotected routes (`C9`), IDOR (`C10`), live security headers/CORS/unauthenticated endpoints (`C11`–`C13`), CORS in code (`C14`), risky configs (`C15`), risky CI workflows (`C16`), vulnerable dependencies (`C17`), missing CSRF (`C18`), missing login rate-limiting (`C19`), unsafe JWT (`C20`), open redirect (`C21`), path traversal (`C22`), and SSRF (`C23`). |
| **Noise Reduction (`--ignore-tests`)** | Automatically isolates test/mock files (`TEST` badge) and lets you toggle **All / Exclude tests / Only tests** so test fixtures don't distort your production security score. |
| **Gemini 5-in-1 Batched Triage** | Groups findings into 5-per-request batches with automatic model fallback (`gemini-3.5-flash-lite` → `gemini-flash-lite-latest` → `gemini-2.5-flash`) to filter false positives, explain threats, and power the interactive **Ask AI** drawer. |
| **Attack Paths (Kill Chains)** | Connects isolated issues (e.g., *hardcoded secret + unprotected endpoint*) into multi-step exploit stories. |
| **Remediation & What-If Simulator** | Generates before/after code diffs, `git apply`-compatible `.patch` files, and lets you tick fixes to preview your projected **0–100 Security Score** live. |
| **Executive Exports & Baselines** | Exports **HTML**, **Markdown**, **PDF**, **SARIF 2.1.0**, **JSON**, SVG score badges, and `baseline.json` for before/after re-scan comparisons. |
| **Localhost Live Probing** | Optional read-only `GET`/`HEAD` checks restricted strictly to `localhost` targets. |

---

## 🚀 Quick Start

### 1. Clone & Install
```bash
git clone https://github.com/Adhyyan6712/RakshakAI.git
cd RakshakAI
pip install -r requirements.txt
```

### 2. Configure Environment (Optional AI Enrichment)
```bash
cp .env.example .env
```
Add your `GEMINI_API_KEY` inside `.env` for 5-in-1 AI triage and explanations. Without an API key, all static checks, scoring, attack paths, and built-in remediation guides still work offline.

### 3. Run the Server
```bash
python run.py
```
*(Or on Windows, double-click `start_server.bat` / `run.bat`, or on Linux/macOS run `./run.sh`)*

Open **[http://127.0.0.1:8000](http://127.0.0.1:8000)** in your browser.

### 4. Deploy Live from GitHub (Free Public URL on Render)
Because RakshakAI runs a Python FastAPI backend + web UI together, this repo includes a ready-to-use `render.yaml` Blueprint:
1. Go to **[dashboard.render.com](https://dashboard.render.com/)** and sign in with GitHub.
2. Click **New +** → **Blueprint** and select **`Adhyyan6712/RakshakAI`**.
3. Optionally paste your `GEMINI_API_KEY` when prompted (or leave blank for offline static + built-in mode) and click **Apply**.
4. Render builds and launches your live `https://rakshakai.onrender.com` URL automatically.

### 5. Docker (Optional)
```bash
docker compose up --build
```

---

## 💻 CLI & CI/CD Usage

Run RakshakAI directly from your terminal or CI pipeline:

```bash
# Scan a directory, ignore test files, fail CI if score < 70 or criticals exist
python -m app.cli ./demo_apps/taskboard --ignore-tests --fail-under 70 --fail-on critical

# Export SARIF 2.1.0 or PR comment Markdown
python -m app.cli . --format sarif --output rakshak.sarif
python -m app.cli . --format pr-comment --ignore-tests
```

---

## 🧪 Running the Test Suite

RakshakAI includes **163 automated tests** covering static rules, scoring math, FastAPI endpoints, SARIF/report generation, Gemini batching, and self-auditing dogfooding:

```bash
pytest tests/
```

---

## 📂 Project Structure

```text
RakshakAI/
├── app/
│   ├── main.py            # FastAPI backend & static UI mounting
│   ├── loader.py          # Safe ZIP, folder, disk-path & dict ingestion
│   ├── scanner.py         # Static scan orchestration, test-file tagging & coverage
│   ├── rules.py           # 23 OWASP-aligned detection checks (C1–C23)
│   ├── taint.py           # Lightweight Python data-flow / taint tracking
│   ├── routes.py          # Endpoint inventory (Flask, FastAPI, Express, Django)
│   ├── attackpaths.py     # Multi-hop kill-chain graph builder
│   ├── autofix.py         # Safe unified diff & patch builder
│   ├── scoring.py         # Transparent 0–100 scoring, what-if & fix plan
│   ├── gemini_client.py   # 5-in-1 batched Gemini client with cache & fallback
│   ├── live_checks.py     # Localhost-only non-destructive HTTP probe
│   ├── report.py          # HTML, Markdown, PDF, PR-comment & SARIF 2.1.0 exporters
│   └── cli.py             # CLI runner for local & CI/CD gating
├── frontend/              # Obsidian & Sunset Amber UI (plain JS, zero innerHTML)
│   ├── index.html
│   ├── styles.css
│   ├── app.js
│   └── assets/            # RakshakAI Phoenix Shield emblem & favicons
├── demo/ & demo_apps/     # Vulnerable & hardened TaskBoard reference apps
├── integrations/          # GitHub Action workflow template
├── tests/                 # 163 pytest unit, integration, API & live Gemini tests
├── run.py                 # Uvicorn server entrypoint
└── requirements.txt       # Python dependencies
```

---

## 🔒 Security & Privacy Guarantees
* **Never executes scanned code:** All source files are read strictly as text.
* **Secrets are masked:** Flagged credentials are redacted in findings and reports.
* **Ephemeral memory:** Scans remain in memory for 1 hour and can be deleted anytime.
* **Self-auditing:** RakshakAI passes its own static audit (`test_we_pass_our_own_audit`).
