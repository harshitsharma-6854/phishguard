# PhishGuard — Chrome Web Store Release Package Guide

> **Important:** PhishGuard has **not** been published to or approved by the Chrome Web Store. Use this checklist and the generated ZIP package for manual review and submission.

---

## 1. Store Listing Copy

### Extension Name (`__MSG_extName__`)
PhishGuard – Website Security Scanner

### Short Description (<= 132 characters)
Privacy-conscious website scanner inspecting URLs, domains, brand impersonation, and webpage forms locally without reading user input.

*Character count check: 130 characters.*

### Detailed Product Description
**Browse Smart. Stay Protected.**

PhishGuard is a local-first Chrome Manifest V3 website security inspection extension built to explain *why* a webpage looks risky without collecting passwords, cookies, form values, or personal browsing history.

#### Core Capabilities
- **Local URL Intelligence Engine:** Analyzes URL length, subdomain depth, Shannon entropy, suspicious ports, IP-literal hosts, percent-encoding obfuscation, Punycode (`xn--`), and misleading credentials or redirect parameters.
- **Public-Suffix Domain Intelligence:** Identifies registrable domains (`eTLD+1`) locally and optionally queries RDAP (`rdap.org`) using only the registrable domain when explicitly opted in.
- **Curated & Custom Brand Protection:** Detects Unicode homoglyph confusables, leetspeak substitutions, Damerau-Levenshtein typosquatting, subdomain spoofing, and combo-squatting lures across both built-in curated brands and user-defined custom protected brands (supporting internationalized domain names).
- **Privacy-Safe Webpage Behavior Inspection:** Observes structural form destinations, hidden/external iframes, external script origins, and navigation redirects via an incremental `MutationObserver` and closed Shadow DOM warning banner—never reading input field values or passwords.
- **Explainable Risk Scoring:** Combines deduplicated independent signals into a normalized 0–100 risk score, separate confidence indicator, and honest `Not Evaluated` state for internal or unscanned pages.
- **Opt-In Public Threat Intelligence & Scheduling:** Optionally downloads OpenPhish Community Feed (`12h` cadence) and user-keyed abuse.ch URLhaus (`15m` cadence) into bounded local storage caches, matching visited URLs locally. Includes user-controlled `chrome.alarms` background refresh (disabled by default).
- **Full Data Portability:** Export and preview-validate imports for allowlist/blocklist rules, custom protected brands, and sanitized scan audit logs (`JSON`/`CSV`).

---

## 2. Permissions & Justification

| Permission | Scope | Why Required |
| --- | --- | --- |
| `storage` | Required | Persists user settings, local allowlist/blocklist rules, custom protected brands, scan history, threat feed caches, and dismissed warning origins in `chrome.storage.local`. |
| `activeTab` | Required | Grants read access to the active tab URL solely when the user clicks the extension popup to inspect a webpage. |
| `webNavigation` | Required | Observes top-level HTTP/HTTPS navigation completion, SPA state transitions, and client redirect qualifiers without requesting `history` or `cookies`. |
| `notifications` | Required | Displays deduplicated desktop alerts for high-risk detections when `highRiskAlertsEnabled` is enabled by the user. |
| `alarms` | Required | Drives optional user-enabled periodic threat intelligence feed refreshes (`12h` OpenPhish / `15m` URLhaus) cleanly across MV3 service worker restarts without persistent background polling. |
| `https://openphish.com/*` | `optional_host_permissions` | Requested only when the user opts in to OpenPhish feed refresh; downloads the public feed locally and transmits zero visited URLs. |
| `https://urlhaus-api.abuse.ch/*` | `optional_host_permissions` | Requested only when the user opts in to abuse.ch URLhaus with a personal `Auth-Key`. |
| `content_scripts` (`https://*/*`, `http://*/*`) | Structural DOM Inspection | Collects structural form/iframe/script metadata and injects the closed Shadow DOM warning banner. No broad `<all_urls>` host permission is declared. |

---

## 3. Privacy & External Threat Intelligence Disclosures

- **Zero Credential / Input Collection:** PhishGuard never reads `<input>` values, password strings, keystrokes, cookies, or page body text.
- **Local-First Processing:** URL, domain, brand impersonation, form/iframe/resource analysis, and explainable risk scoring run 100% locally offline.
- **Opt-In External Lookups (Disabled by Default):**
  - **OpenPhish Community Feed (`https://openphish.com/feed.txt`):** Non-commercial use only per OpenPhish Terms. Downloaded into local cache; visited URLs are never transmitted externally.
  - **abuse.ch URLhaus (`https://urlhaus-api.abuse.ch/`):** Requires a user-supplied free `Auth-Key` from `auth.abuse.ch` (fair use, non-commercial unless licensed). Never included in build or exported files.
  - **RDAP Lookup (`https://rdap.org/domain/<domain>`):** Disabled by default; sends only the ASCII registrable domain when enabled.
- **URL Sanitization:** Query parameters and fragments are stripped by default (`stripQueryParams: true`), with optional origin-only history anonymization (`anonymizeLocalHistoryUrl`).

---

## 4. Reproducible Release Build & Verification

Run the verified production build and ZIP packager from a clean dependency install:

```bash
npm ci
npm run build
npm test
npm run package:release
```

- **Verified Release Archive Output:** `release/phishguard-v0.6.0.zip`
- **Excluded from Release Archive:** `tests/`, test fixtures, Playwright outputs, source maps (`.map`), `.env*`, and `node_modules/`.
- **Included Manifest Resources Verified:** `manifest.json`, `_locales/en/messages.json`, `background.js`, `content.js`, `popup.html`, `dashboard.html`, `options.html`, `icons/icon-16.png`, `icons/icon-32.png`, `icons/icon-48.png`, `icons/icon-128.png`.

---

## 5. Chrome Web Store Submission Checklist

### Icons Checklist
- [x] `icons/icon-16.png` (16x16 toolbar icon)
- [x] `icons/icon-32.png` (32x32 toolbar/Retina icon)
- [x] `icons/icon-48.png` (48x48 extensions manager icon)
- [x] `icons/icon-128.png` (128x128 Chrome Web Store listing & install dialog icon)

### Store Screenshots Checklist (Recommended 1280×800 PNG/JPEG)
- [ ] **Screenshot 1:** Extension Popup showing risk score gauge, verdict badge, findings preview, and privacy footer on an inspected site.
- [ ] **Screenshot 2:** SOC Security Dashboard Overview with scan summary KPIs and risk distribution breakdown.
- [ ] **Screenshot 3:** Detailed Website Analysis view displaying URL/domain telemetry, brand checks, and explainable signals.
- [ ] **Screenshot 4:** Threat Intelligence & Settings view showing opt-in feed health, scheduled refresh status, and Custom Protected Brands.
- [ ] **Screenshot 5:** In-page isolated Shadow DOM security warning banner on a simulated high-risk fixture page.

### Owner Information to Complete Before Submission
- **Developer Support Email:** `[OWNER TO COMPLETE BEFORE SUBMISSION]`
- **Published Privacy Policy URL:** `[OWNER TO COMPLETE BEFORE SUBMISSION]`
- **Developer Homepage / Repository URL:** `[OWNER TO COMPLETE BEFORE SUBMISSION]`
- **Data Usage Certification:** Complete the Chrome Web Store Privacy Practices tab matching Section 3 above (confirming limited use, local storage, zero sale/transfer of browsing data).

---

## 6. Known Honest Limitations

- Chrome Manifest V3 does not expose raw X.509 SSL/TLS certificate chains to extensions; only URL transport protocol (`https` vs `http`) is observable.
- Heuristic brand, lexical, and DOM detections identify suspicious structural patterns, **not** mathematical certainty of phishing; false positives and false negatives are possible.
- Built-in public suffix and curated brand catalogs cover high-priority subsets rather than the full Mozilla Public Suffix List (custom brands expand organization-specific coverage).
- OpenPhish Community Feed is restricted to non-commercial community use, and URLhaus requires a personal `Auth-Key`.
- Scheduled background alarms rely on Chrome's browser scheduler (`chrome.alarms`) while Chromium is running and may defer slightly during OS sleep.
