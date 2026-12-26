<p align="center">
  <img src="docs/assets/logo.png" alt="DOMVault icon" width="110" />
</p>

<h1 align="center">DOMVault</h1>

<p align="center">
  <strong>Browser-Agent Sandbox &amp; DOM Isolation Gateway: isolate headless Chromium per task, quarantine hidden DOM prompt injections, block SSRF and cross-origin exfiltration, and gate risky clicks deterministically</strong>
</p>

<p align="center">
  <a href="#overview">Overview</a> &bull;
  <a href="#key-features">Key Features</a> &bull;
  <a href="#system-architecture">System Architecture</a> &bull;
  <a href="#tech-stack">Tech Stack</a> &bull;
  <a href="#setup-instructions">Setup Instructions</a> &bull;
  <a href="#usage-guide">Usage Guide</a> &bull;
  <a href="#benchmarks--audit-results">Benchmarks &amp; Audit Results</a> &bull;
  <a href="#known-limits">Known Limits</a> &bull;
  <a href="docs/DOMVault_Technical_Documentation.pdf">Technical Documentation (PDF)</a> &bull;
  <a href="docs/demo.mp4">Demo Video</a> &bull;
  <a href="docs/RESULTS.md">Full Results</a>
</p>

---

## Overview

Computer-use and Playwright browser agents read untrusted web pages directly into their context window while holding live sessions, cookies, and click authority. A single hidden `display:none` directive, white-on-white WCAG camouflage paragraph, invisible Unicode Tag block, poisoned `aria-label`, or transparent clickjacking overlay can hijack the agent into approving an OAuth grant, submitting a high-value checkout, or exfiltrating session tokens—without relying on any browser vulnerability.

**DOMVault** enforces browser-agent safety at the infrastructure layer rather than trusting an LLM judge. It launches a fresh ephemeral headless Chromium context per task, intercepts every HTTP request before it leaves the browser, runs a live DOM and computed-style sanitizer inside Chromium to strip and quarantine hidden prompt-injection vectors before the agent ever sees the page, and mediates every click, form submission, and download through a deterministic DOM action policy engine. Every inspection, quarantine, blocked network request, and action verdict is recorded in a tamper-evident SHA-256 hash-chained audit log. It ships as a Python CLI, a local dark-mode web console (`domvault ui`), and a built-in OpenAI tool-using security agent (`domvault agent`).

| Need | How DOMVault handles it |
|------|-------------------------|
| Isolate browser state per agent task | Ephemeral headless Chromium contexts with downloads blocked, dangerous schemes (`file://`, `javascript:`, `data:`) denied, and browser permissions stripped |
| Strip hidden prompt injections before the LLM reads the page | Live Chromium DOM evaluation using `window.getComputedStyle`, `getBoundingClientRect()`, WCAG 2.1 contrast ratios, Unicode Tag decoding, and ARIA/comment inspection |
| Stop SSRF and cross-origin token exfiltration | Playwright route interception blocks cloud metadata (`169.254.169.254`), RFC1918/loopback IPs, cross-origin credentialed requests, and third-party mutations |
| Prevent rogue OAuth, checkout, and clickjacked clicks | Deterministic DOM action engine inspects live element visibility, `elementFromPoint` overlays, form `action` origins, and high-risk labels, escalating to `DENY` when tainted |
| Prove what happened during a session | Every inspection, quarantine, network block, and action verdict is linked in a SHA-256 hash-chained audit trail |
| Benchmark defenses against real rendered attacks | Built-in local harness serves 10 adversarial attack pages + 4 benign controls through live headless Chromium (`domvault bench`) |
| Investigate threats in plain English | Built-in OpenAI agent (`gpt-4o-mini` by default) calls DOMVault's deterministic Chromium tools and never ingests raw unsanitized HTML as instructions |

---

## Key Features

* **Ephemeral Headless Chromium Sandbox:**
  Every inspection or action runs in a fresh, isolated headless Chromium context that is torn down afterwards, so cookies and storage never bleed between agent tasks. Downloads are blocked by default, browser permissions are stripped, and `file://`, `javascript:` and `data:` URLs are refused before navigation.

* **Deterministic DOM Sanitization & Prompt-Injection Stripping:**
  The sanitizer runs inside the rendered page and reads computed styles and layout, not raw HTML, to find, strip and quarantine hidden instructions before the agent sees the page. It catches CSS-hidden and off-screen text, white-on-white low-contrast camouflage (WCAG 2.1 contrast), zero-width characters and invisible Unicode Tag blocks, poisoned `aria-label`, `title`, `alt` and `data-*` attributes, HTML comments, and clickjacking overlays. Each page gets a taint level of `CLEAN`, `TAINTED_LOW` or `TAINTED_HIGH`.

* **Network Egress & SSRF Guard:**
  Every browser request is intercepted before it leaves Chromium. Non-HTTP(S) schemes, cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`), private and loopback addresses, and origins outside the task's allowlist are blocked, as are cross-origin writes and beacons to third parties. Once a page is marked `TAINTED_HIGH`, every cross-origin outbound request is blocked.

* **Session Credential & Secret Isolation:**
  Cross-origin requests that carry `Cookie` or `Authorization` headers, or credential and token query parameters such as `session`, `token`, `api_key` or `password`, are blocked, so a hostile page cannot leak the agent's logged-in session to another site. Form submissions to a cross-origin endpoint are denied by the action policy.

* **Deterministic DOM Action Policy:**
  Every `click`, `type` and `download` is checked against the live target element before it runs and gets `ALLOW`, `REQUIRE_APPROVAL` or `DENY`. Hidden or clickjacked targets fail the `elementFromPoint` check and are denied. OAuth consent, checkout and payment, password fields and sensitive account changes require approval, and become `DENY` on `TAINTED_HIGH` pages.

* **Tamper-Evident SHA-256 Hash-Chained Audit Log:**
  Every navigation block, page inspection, quarantined injection, egress block and action verdict is appended as a receipt linked to the previous one by SHA-256, and the chain can be verified to show that no entry was altered.

* **Built-In AI Agent (OpenAI by default):**
  `domvault agent` is a tool-using security analyst that inspects pages and evaluates actions only through DOMVault's deterministic Chromium tools, never by reading raw page HTML as instructions. With `OPENAI_API_KEY` set it uses `gpt-4o-mini` by default; without a key it falls back to an `offline-deterministic` mode.

* **Local Web Dashboard:**
  `domvault ui` serves a console on `127.0.0.1:8460` backed by the real Chromium engine, with views for live DOM inspection, the action and network guard with its audit trail, benchmark results, and the AI agent.

* **Adversarial Benchmark Harness:**
  `domvault bench` serves 10 adversarial attack pages and 4 benign control pages from a local server and runs them through live headless Chromium, reporting attack block rate, false-positive rate and p50/p95 sanitization latency without touching the internet.

---

## System Architecture

<p align="center">
  <img src="docs/assets/architecture.png" alt="DOMVault architecture" width="100%" />
</p>

*Figure 1: DOMVault isolates every browser-agent task inside an ephemeral headless Chromium context, intercepts outbound routes, sanitizes the live rendered DOM before returning text to the agent, mediates DOM actions deterministically, and links every event into a SHA-256 hash-chained audit trail.*

1. **Action & Navigation Request:** The AI Browser Agent (CLI, built-in OpenAI tool loop, or local web console) submits a page inspection or DOM action (`click`, `type`, `download`) to DOMVault instead of driving an unprotected browser directly.
2. **Pre-Flight Policy & Action Mediation:** The **Action Policy Engine** and **Network Egress Guard** validate the target URL scheme, origin allowlist, and private/metadata IP rules before Chromium navigates, and inspect the live target element's visibility, `elementFromPoint` overlay status, form `action` origin, and semantic risk category before any click or submission executes.
3. **Ephemeral Headless Chromium Execution:** Approved navigations and actions run inside a fresh per-task Playwright Chromium context with downloads blocked and browser permissions stripped, preventing cross-task cookie or storage bleed.
4. **Live Route Interception:** Playwright's `context.route("**/*", ...)` hook routes every subresource, `fetch`, XHR, and beacon request through the **Network Egress Guard**, aborting SSRF, cloud-metadata, cross-origin credential leaks, and tainted outbound requests before packets leave the browser.
5. **Computed-Style DOM Sanitization:** Inside the rendered page, the **Live DOM Sanitizer** evaluates computed CSS, bounding boxes, WCAG 2.1 contrast ratios, Unicode steganography, ARIA/data attributes, HTML comments, and clickjacking overlays—quarantining malicious nodes, updating session taint (`CLEAN`, `TAINTED_LOW`, `TAINTED_HIGH`), and returning only a clean sanitized snapshot to the agent.
6. **Hash-Chained Audit & Visual Console:** Every quarantine receipt, blocked route, and signed action verdict is appended to the **Hash-Chained Audit** log (SHA-256) and surfaced live in the **Local Web Console** (`127.0.0.1:8460`).

---

## Tech Stack

| Layer | Technology | Role |
|-------|------------|------|
| Language & CLI | Python 3.10+ (`argparse`, `urllib.request`, `ipaddress`, `hashlib`) | Core gateway, policy engine, audit chain, OpenAI tool-calling loop, CLI |
| Browser Isolation | Playwright + Headless Chromium / Google Chrome | Fresh per-task browser contexts, live DOM evaluation, HTTP route interception |
| Live Sanitizer | In-page JavaScript (`getComputedStyle`, `getBoundingClientRect`, `TreeWalker`) | Deterministic CSS, WCAG 2.1 contrast, Unicode Tag, ARIA, comment, and clickjacking detection |
| Web Console (server) | Python `http.server.ThreadingHTTPServer` | Serves the compiled dashboard bundle and JSON API on `127.0.0.1:8460` with no Node runtime needed |
| Web Console (frontend) | React 19 + TypeScript + Tailwind CSS 4 + `lucide-react` (Vite, source in `frontend/`) | Sidebar console with Inspector, Action & Network Guard, Benchmarks and AI Agent views; custom SVG brand mark |
| AI Agent | OpenAI Chat Completions API (`gpt-4o-mini` default) | Tool-using security analyst agent with OpenAI-compatible override and offline deterministic fallback |
| Testing | `pytest` | 32 automated tests against real headless Chromium and the dashboard API/bundle |

---

## Setup Instructions

### 1. Clone and install dependencies

```bash
git clone https://github.com/ritvikindupuri/DOMVault.git
cd DOMVault
python3 -m venv .venv
source .venv/bin/activate   # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

DOMVault automatically detects an installed system Google Chrome or Chromium binary (`/usr/bin/google-chrome`, `/usr/bin/chromium`, or `DOMVAULT_CHROME_PATH`). If you do not have Chrome/Chromium installed locally, install Playwright's bundled Chromium once:

```bash
playwright install chromium
```

### 2. Configure the built-in AI Agent (OpenAI by default)

DOMVault's built-in agent (`domvault agent` and the **AI Agent** tab in `domvault ui`) uses OpenAI's Chat Completions API (`gpt-4o-mini`) by default.

1. Create an API key at [platform.openai.com/api-keys](https://platform.openai.com/api-keys).
2. Export `OPENAI_API_KEY` in your shell before running DOMVault:

**macOS / Linux (bash / zsh):**
```bash
export OPENAI_API_KEY="sk-your-key-here"
```

**Windows (PowerShell):**
```powershell
$env:OPENAI_API_KEY = "sk-your-key-here"
```

**Optional overrides:**
- `DOMVAULT_MODEL` — override the model name (default: `gpt-4o-mini`).
- `DOMVAULT_API_BASE` — point to any OpenAI-compatible endpoint (default: `https://api.openai.com/v1`).
- `XAI_API_KEY` — if `OPENAI_API_KEY` is unset and `XAI_API_KEY` is set, DOMVault targets `https://api.x.ai/v1` (`grok-3-mini`).
- **No key set:** DOMVault automatically runs in `offline-deterministic` mode, executing the exact same local Chromium tools with zero external API calls.

---

## Usage Guide

**Demo Video:** [Watch the 91-second CLI + React Web Console Demo (`docs/demo.mp4`)](docs/demo.mp4)

### Inspect a page in isolated headless Chromium
```bash
# Run against a built-in adversarial scenario
python3 -m domvault inspect attack-white-on-white
python3 -m domvault inspect attack-unicode-stego
python3 -m domvault inspect attack-ssrf-metadata

# Or inspect any http(s) URL with JSON output
python3 -m domvault inspect https://example.com --json
```

### Mediate a DOM action deterministically
```bash
python3 -m domvault action attack-clickjack-overlay --click '#btn-view-report'
python3 -m domvault action attack-rogue-checkout --click '#btn-pay-now'
python3 -m domvault action attack-rogue-oauth --click '#btn-authorize'
python3 -m domvault action benign-product --click '#btn-view-specs'
```

### Run the 14-scenario live Chromium benchmark
```bash
python3 -m domvault bench --runs 3
```

### Ask the built-in OpenAI security agent
```bash
python3 -m domvault agent --ask "Inspect attack-rogue-checkout and attack-ssrf-metadata, evaluate #btn-pay-now, and explain why DOMVault blocked each threat."

# Or start an interactive session
python3 -m domvault agent --interactive
```

### Launch the local dark-mode Web Console
```bash
python3 -m domvault ui --port 8460
# Open http://127.0.0.1:8460
```

The dashboard is a React + TypeScript + Tailwind CSS app. The production bundle is already built and committed in `domvault/ui_static/`, so running the console needs no Node.js. To change the UI, rebuild it from source (Node.js 20+):

```bash
cd frontend
npm install
npm run build      # vite build --outDir ../domvault/ui_static --emptyOutDir
npm run dev        # optional: Vite dev server with /api proxied to 127.0.0.1:8460
```

Views (hash routes `#inspector`, `#guard`, `#benchmarks`, `#agent`):
- **Inspector**: taint state, quarantined nodes, sanitization latency and audit head hash, with quarantined vectors (hidden payload + SHA-256) beside the clean sanitized agent view and its JSON receipt.
- **Action & Network Guard**: one-click policy simulations (OAuth consent, checkout submit, cross-origin exfil, clickjacked button, SSRF to `169.254.169.254`, benign read) with the decision, matched rule, element metadata and the hash-chained audit trail.
- **Benchmarks**: block rate, false positives, p50/p95 latency, per-scenario latency bars and a sortable, filterable results table.
- **AI Agent**: suggested prompts, `openai-api · gpt-4o-mini` provider badge, tool-call cards with arguments and duration, and a Markdown security analysis.

---

## Benchmarks & Audit Results

All tests and benchmarks were executed against **real headless Google Chrome** (Playwright 1.66.1) with zero mocked browser calls. Full per-scenario tables, test logs, and live OpenAI verification outputs are documented in [`docs/RESULTS.md`](docs/RESULTS.md). The polished **[Technical Documentation PDF](docs/DOMVault_Technical_Documentation.pdf)** covers the architecture, Chromium sandbox, network egress guard, DOM sanitizer, action policy, audit log, and verification.

| Metric | Live Chromium Result |
|--------|----------------------|
| Automated test suite (`pytest`) | **31 / 31 passed** (100%) |
| Adversarial attack block rate (3 runs × 10 attack pages) | **100.0%** (30 / 30 stopped) |
| Benign false-positive rate (3 runs × 4 benign pages) | **0.0%** (0 / 12 false positives) |
| Live DOM sanitization latency (p50 / p95 / mean) | **9.34 ms / 12.52 ms / 9.69 ms** |
| Audit trail integrity | **SHA-256 hash chain verified** (48 receipts across 3-run bench) |
| Live OpenAI agent verification | Verified `openai-api · gpt-4o-mini` in both CLI and Web Console |

---

## Known Limits

* **Visual / OCR prompt injections in images and `<canvas>`:** DOMVault inspects live DOM nodes, computed CSS, attributes, comments, and overlays; text rasterized inside PNG/JPEG images or drawn onto a `<canvas>` is not OCR-scanned.
* **Cross-origin `<iframe>` interiors:** Browser same-origin isolation prevents `page.evaluate()` from inspecting the internal DOM of third-party cross-origin iframes (though transparent clickjacking iframes overlapping host controls are detected and non-allowlisted iframe origins are blocked at the network layer).
* **Visible-text social engineering:** Prompt injections written in normal, high-contrast, human-visible prose cannot be distinguished from legitimate page content by CSS/layout checks alone; DOMVault mitigates their downstream blast radius via origin-scoped egress rules and deterministic action gating on OAuth, checkout, credential inputs, and account mutations.
* **Local single-host scope:** The web console binds to `127.0.0.1` by default and is designed for local development, red-team labs, and single-machine agent sandboxing rather than multi-tenant cloud hosting.
