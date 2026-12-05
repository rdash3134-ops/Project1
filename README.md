# Phishing Email & Header Analyser

A standalone, client-side single-page web application for inspecting raw email headers and `.eml` files to detect phishing, spoofing, authentication failures, deceptive links, risky attachments, and social-engineering heuristics.

## Key Properties

- **100% Local & Private**: All parsing, SHA-256 attachment hashing, rule evaluation, and report generation occur strictly in browser memory. No email data is ever persisted (`localStorage`/`sessionStorage`/cookies unused) or transmitted (`connect-src 'none'`).
- **Zero Dependencies & Runs Anywhere**: Built with modular vanilla HTML, CSS, and JavaScript. Opens directly via `file://` (double-click `index.html`) or any static web server.
- **Inert & XSS-Safe**: Uses `DOMParser` inertly without attaching untrusted HTML to the live DOM; URLs are defanged (`hxxp`, `[.]`) and never rendered as clickable links.
- **Configurable Scoring**: All rule weights, thresholds, brand lists, suspicious TLDs, and corroboration bonuses reside in `src/config/scoring-config.js`.

## Project Structure

- `index.html` — Single-page application shell with strict Content Security Policy
- `styles/app.css` — Responsive light/dark theme stylesheet (`360px` to desktop, print styles)
- `src/config/scoring-config.js` — Tunable scoring weights, thresholds, and indicator lists
- `src/parser/` — RFC 2047/2231/3492 encoding, RFC 5322 headers, `Received` hop chain, SPF/DKIM/DMARC/ARC parser, recursive MIME parser
- `src/rules/` — Modular detection rules (`HDR-*`, `HOP-*`, `AUTH-*`, `IDN-*`, `URL-*`, `ATT-*`, `BOD-*`)
- `src/scoring/scorer.js` — Weighted scoring (0–100), corroboration bonuses, and `AnalysisResult` builder
- `src/engine/` — Web Worker (`worker.js`) for HTTP(S) and chunked async fallback (`analyzer.js`) for `file://`
- `src/export/exporter.js` — JSON, IOC CSV/TXT, ticket summary, printable HTML export with recipient redaction
- `src/samples/sample-emails.js` — Built-in benign and phishing `.eml` samples
- `src/ui/` — Safe DOM helpers and UI controller
- `tests/` — Unit tests, 105-header corpus test, 200-email accuracy benchmark, security/performance tests, and browser test runner (`tests/test-runner.html`)
- `docs/traceability-matrix.md` — Full SRS requirements traceability matrix

## Running the App & Tests

- **Use the App**: Open `index.html` directly in any modern browser (`file://`), or serve the directory with any static server (e.g., `python -m http.server 8080`).
- **Run the Test Suite**: Open `tests/test-runner.html` in a browser (via `file://` or static server).
