# Requirements Traceability Matrix

Maps every SRS requirement ID (Section 2.5, Section 3, Section 4, Section 5) to its implementing module(s) and verification test case(s).

## Design & Implementation Constraints

| ID | Description | Implementation | Verification |
| :--- | :--- | :--- | :--- |
| C-1 | Client-side processing only; no email leaves browser | `src/engine/analyzer.js`, `src/parser/*`, `src/rules/*` | `tests/security-tests.js` (zero storage/network), CSP `connect-src 'none'` |
| C-2 | No network requests in default mode | `index.html` CSP `connect-src 'none'` | Browser network inspection / CSP verification |
| C-3 | Static HTML, CSS, JS with no server dependency | `index.html`, `styles/app.css`, `src/*` | Opens directly on `file://` and static `http.server` |
| C-4 | Zero unpinned third-party libraries | Zero external runtime dependencies | File inventory check |
| C-5 | Email content never rendered as live HTML | `src/parser/mime-parser.js` (`DOMParser`), `src/ui/dom-helpers.js` | `tests/security-tests.js` (XSS payload tests) |

## Functional Requirements

| ID | Priority | Summary | Implementation | Verification |
| :--- | :--- | :--- | :--- | :--- |
| FR-1.1 | M | Text area for raw email / headers | `index.html` (`#raw-email-input`), `src/ui/app.js` | Browser UI verification |
| FR-1.2 | M | `.eml`/`.txt` picker & drag-and-drop | `index.html` (`#file-input`, `#drop-zone`), `src/ui/app.js` | Browser UI verification |
| FR-1.3 | M | Reject files > 10 MB | `src/config/scoring-config.js`, `src/ui/app.js`, `src/parser/email-parser.js` | `tests/security-tests.js` / `app.js` guard |
| FR-1.4 | M | Detect headers-only vs headers+body | `src/parser/header-parser.js` (`splitHeaderAndBody`), `src/rules/body-rules.js` | `tests/unit-tests.js` (`HeaderParser: splitHeaderAndBody`) |
| FR-1.5 | M | CRLF/LF and RFC 5322 folded headers | `src/parser/encoding.js`, `src/parser/header-parser.js` | `tests/unit-tests.js`, `tests/corpus-100.js` |
| FR-1.6 | S | Load sample (benign + phishing) | `src/samples/sample-emails.js`, `src/ui/app.js` | `tests/unit-tests.js`, Browser UI verification |
| FR-1.7 | M | Clear action removes all from memory | `src/ui/app.js` (`#clear-btn`) | Browser UI verification |
| FR-1.8 | C | `.msg` export guidance | `src/ui/app.js` (`handleFile`) | `handleFile` `.msg` branch |
| FR-2.1 | M | Parse headers preserving order/duplicates | `src/parser/header-parser.js` (`parseHeaders`) | `tests/unit-tests.js` (`HeaderParser: preserves order`) |
| FR-2.2 | M | Decode RFC 2047 Base64/QP words | `src/parser/encoding.js` (`decodeRfc2047`) | `tests/unit-tests.js`, `tests/corpus-100.js` |
| FR-2.3 | M | Key fields summary | `src/parser/header-parser.js` (`buildHeaderSummary`), `src/ui/app.js` | `renderOverview` UI verification |
| FR-2.4 | S | Searchable, filterable header table | `src/ui/app.js` (`renderHeadersTab`) | Browser UI verification |
| FR-2.5 | M | Flag missing/malformed mandatory headers | `src/rules/header-rules.js` (`HDR-001`) | `tests/unit-tests.js` (`Rule HDR-001`) |
| FR-2.6 | S | Flag future/implausibly old Date header | `src/rules/header-rules.js` (`HDR-002`) | `tests/unit-tests.js` (`Rule HDR-002`) |
| FR-3.1 | M | Extract & order Received bottom-to-top | `src/parser/header-parser.js` (`parseReceivedChain`) | `tests/unit-tests.js` (`parseReceivedChain`) |
| FR-3.2 | M | Extract host, IP, protocol, timestamp | `src/parser/header-parser.js` (`parseSingleReceived`) | `tests/unit-tests.js`, `tests/corpus-100.js` |
| FR-3.3 | S | Calculate & flag hop delay > threshold | `src/rules/header-rules.js` (`HOP-001`) | `tests/unit-tests.js` (`HOP-001`) |
| FR-3.4 | S | Flag non-monotonic timestamps | `src/rules/header-rules.js` (`HOP-002`) | `tests/unit-tests.js` (`HOP-002`) |
| FR-3.5 | M | Classify originating IP | `src/parser/header-parser.js` (`classifyIp`), `HOP-004` | `tests/unit-tests.js` (`classifyIp`, `HOP-004`) |
| FR-3.6 | S | Flag HELO vs reverse-DNS mismatch | `src/rules/header-rules.js` (`HOP-003`) | `tests/unit-tests.js` (`HOP-003`) |
| FR-3.7 | S | Visual hop timeline | `src/ui/app.js` (`renderDeliveryPathTab`), `styles/app.css` | Browser UI verification |
| FR-4.1 | M | Parse Authentication-Results (SPF/DKIM/DMARC) | `src/parser/header-parser.js`, `AUTH-001..004` | `tests/unit-tests.js` (`AUTH-001..008`) |
| FR-4.2 | M | Parse Received-SPF & DKIM-Signature | `src/parser/header-parser.js` (`parseDkimSignature`), `src/ui/app.js` | `tests/unit-tests.js`, `tests/corpus-100.js` |
| FR-4.3 | M | DKIM d= vs From domain alignment | `src/parser/header-parser.js`, `AUTH-004` | `tests/unit-tests.js` (`AUTH-004`) |
| FR-4.4 | M | SPF Return-Path vs From alignment | `src/parser/header-parser.js`, `AUTH-005` | `tests/unit-tests.js` (`AUTH-005`) |
| FR-4.5 | S | Display DMARC policy and disposition | `src/parser/header-parser.js`, `src/ui/app.js` (`renderAuthTab`) | `tests/unit-tests.js`, Browser UI |
| FR-4.6 | C | Parse ARC headers and chain status | `src/parser/header-parser.js`, `AUTH-008` | `tests/unit-tests.js` (`AUTH-008`), `tests/corpus-100.js` |
| FR-4.7 | M | State when authentication results absent | `src/rules/auth-rules.js` (`AUTH-006`), `renderAuthTab` | `tests/unit-tests.js` (`AUTH-006`) |
| FR-4.8 | S | Warn on multiple Authentication-Results | `src/rules/auth-rules.js` (`AUTH-007`) | `tests/unit-tests.js` (`AUTH-007`) |
| FR-5.1 | M | Compare From/Reply-To/Return-Path/Sender | `src/rules/identity-rules.js` (`IDN-001`) | `tests/unit-tests.js` (`IDN-001`) |
| FR-5.2 | M | Display name email/brand spoof | `src/rules/identity-rules.js` (`IDN-002`) | `tests/unit-tests.js` (`IDN-002`) |
| FR-5.3 | M | Look-alike domain detection | `src/rules/rule-registry.js`, `IDN-003` | `tests/unit-tests.js` (`IDN-003`), `tests/eval-200.js` |
| FR-5.4 | M | Mixed-script, homoglyph, punycode | `src/parser/encoding.js`, `rule-registry.js`, `IDN-004` | `tests/unit-tests.js` (`IDN-004`), `tests/eval-200.js` |
| FR-5.5 | S | Free-mail corporate identity flag | `src/rules/identity-rules.js` (`IDN-005`) | `tests/unit-tests.js` (`IDN-005`), `tests/eval-200.js` |
| FR-5.6 | S | Suspicious / high-risk TLD flag | `src/rules/identity-rules.js` (`IDN-006`) | `tests/unit-tests.js` (`IDN-006`) |
| FR-5.7 | S | Subdomain depth / brand in subdomain | `src/rules/identity-rules.js` (`IDN-007`) | `tests/unit-tests.js` (`IDN-007`) |
| FR-6.1 | M | Extract URLs from text & HTML | `src/parser/mime-parser.js` | `tests/unit-tests.js` (`URL-001..007`) |
| FR-6.2 | M | Anchor text vs href mismatch | `src/rules/url-rules.js` (`URL-001`) | `tests/unit-tests.js` (`URL-001`) |
| FR-6.3 | M | IP host, port, userinfo, long/encoded URLs | `src/rules/url-rules.js` (`URL-002`, `URL-003`) | `tests/unit-tests.js` (`URL-002`, `URL-003`) |
| FR-6.4 | M | Known URL shorteners | `src/rules/url-rules.js` (`URL-004`) | `tests/unit-tests.js` (`URL-004`) |
| FR-6.5 | S | Unwrap SafeLinks/Proofpoint/Barracuda/Google | `src/rules/url-rules.js` (`URL-007`) | `tests/unit-tests.js` (`URL-007`), `tests/eval-200.js` |
| FR-6.6 | M | Look-alike/homoglyph checks on URL hosts | `src/rules/url-rules.js` (`URL-005`) | `tests/unit-tests.js` (`URL-005`) |
| FR-6.7 | M | Defanged URLs (`hxxp`, `[.]`) & copy action | `src/rules/rule-registry.js`, `src/ui/app.js` | `tests/unit-tests.js`, Browser UI |
| FR-6.8 | M | Never render URLs as clickable links | `src/ui/app.js` (`renderUrlsTab`) | `tests/security-tests.js`, Browser UI inspection |
| FR-7.1 | M | List MIME attachments (name/type/size) | `src/parser/mime-parser.js`, `renderAttachmentsTab` | `tests/unit-tests.js` |
| FR-7.2 | M | High-risk attachment extensions | `src/rules/attachment-rules.js` (`ATT-001`) | `tests/unit-tests.js` (`ATT-001`) |
| FR-7.3 | M | Double extensions & RTL override | `src/rules/attachment-rules.js` (`ATT-002`) | `tests/unit-tests.js` (`ATT-002`) |
| FR-7.4 | S | Content-Type vs extension mismatch | `src/rules/attachment-rules.js` (`ATT-003`) | `tests/unit-tests.js` (`ATT-003`) |
| FR-7.5 | S | Local SHA-256 hashes | `src/parser/encoding.js` (`sha256Hex`) | `tests/unit-tests.js` (`sha256Hex`, `ATT-001..003`) |
| FR-7.6 | M | Never execute, open, or render attachments | `src/parser/mime-parser.js`, `renderAttachmentsTab` | Code & UI verification |
| FR-8.1 | M | Urgency and pressure language | `src/rules/body-rules.js` (`BOD-001`) | `tests/unit-tests.js` (`BOD-001..006`) |
| FR-8.2 | M | Credential/payment/gift card/wire requests | `src/rules/body-rules.js` (`BOD-002`) | `tests/unit-tests.js` (`BOD-001..006`) |
| FR-8.3 | S | Generic greeting + action request | `src/rules/body-rules.js` (`BOD-003`) | `tests/unit-tests.js` (`BOD-001..006`) |
| FR-8.4 | S | Hidden text, zero-width, tiny/same-color | `src/rules/body-rules.js` (`BOD-004`) | `tests/unit-tests.js` (`BOD-001..006`) |
| FR-8.5 | M | Embedded forms and scripts in HTML | `src/rules/body-rules.js` (`BOD-005`) | `tests/unit-tests.js` (`BOD-001..006`) |
| FR-8.6 | S | Remote images & 1x1 tracking pixels | `src/rules/body-rules.js` (`BOD-006`) | `tests/unit-tests.js` (`BOD-001..006`) |
| FR-8.7 | M | Show matching excerpt per heuristic | `src/rules/body-rules.js`, `renderBodyTab` | `tests/unit-tests.js` |
| FR-9.1..9.6 | M/S | 0-100 score, verdicts, explanations, breakdown, advisory notice, single config | `src/scoring/scorer.js`, `src/config/scoring-config.js` | `tests/unit-tests.js`, `tests/eval-200.js` |
| FR-10.1..10.5 | M/S | JSON, printable HTML/PDF, IOC CSV/TXT, Copy summary, recipient redaction | `src/export/exporter.js`, `src/ui/app.js` (`renderReportTab`) | `tests/unit-tests.js` (`Exporter`) |

## External Interfaces & Non-Functional Requirements

| ID | Summary | Implementation | Verification |
| :--- | :--- | :--- | :--- |
| UI-1..UI-5 | SPA tabs, responsive 360px+, dark/light mode, icon+text+colour severity, wrapping | `index.html`, `styles/app.css`, `src/ui/app.js` | Browser UI verification |
| SI-1, SI-2, CI-1, CI-2 | Standard Browser APIs only, no server API, zero outbound traffic | `index.html` CSP, `src/*` | `tests/security-tests.js` + CSP check |
| NFR-P1..P3 | <2s (500KB), <15s (10MB non-blocking), <1MB page weight | `src/engine/worker.js`, `src/engine/analyzer.js` | `tests/security-tests.js` + asset size check |
| NFR-S1..S6 | Memory-only, inert DOMParser, escaped output, strict CSP, local notice, ReDoS caps | `src/ui/dom-helpers.js`, `index.html`, `src/parser/*` | `tests/security-tests.js` |
| NFR-R1, R2 | No crash on malformed input; >=100 header corpus | `src/parser/email-parser.js` | `tests/corpus-100.js` (105 sets) |
| NFR-U1..U3 | <=3 steps, expandable tech detail, Gmail/Outlook/Apple/Yahoo guide | `index.html`, `src/ui/app.js` | Browser UI verification |
| NFR-A1..A3 | WCAG 2.2 AA, keyboard nav, ARIA roles & live regions | `index.html`, `styles/app.css`, `src/ui/app.js` | Browser UI & keyboard verification |
| NFR-M1..M3 | Modular separation, per-rule ID/weight/test, runs on `file://` unchanged | `src/*` classic deferred modules | `file://` & static HTTP verification |
