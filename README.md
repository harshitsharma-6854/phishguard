<div align="center">

<img src="assets/banner.png" alt="PhishGuard – Website Security Scanner Banner" width="100%" />

<br /><br />

![Manifest](https://img.shields.io/badge/Manifest-V3-26C289?style=for-the-badge&labelColor=111822)
![Stack](https://img.shields.io/badge/Stack-React%20%C2%B7%20TS%20%C2%B7%20Vite-38BDF8?style=for-the-badge&labelColor=111822)
![Unit Tests](https://img.shields.io/badge/Vitest-91%20Passing-26C289?style=for-the-badge&labelColor=111822)
![E2E Tests](https://img.shields.io/badge/Playwright-6%20Passing-38BDF8?style=for-the-badge&labelColor=111822)
![License](https://img.shields.io/badge/License-MIT-8B5CF6?style=for-the-badge&labelColor=111822)

<br />

[![Install](https://img.shields.io/badge/INSTALL-26C289?style=for-the-badge)](#how-to-add-phishguard-to-chrome)
[![Demo](https://img.shields.io/badge/DEMO-38BDF8?style=for-the-badge)](#demo)
[![Architecture](https://img.shields.io/badge/ARCHITECTURE-8B5CF6?style=for-the-badge)](#architecture-overview)
[![Tests](https://img.shields.io/badge/TESTS-1F2937?style=for-the-badge)](#setup-build--testing)
[![License](https://img.shields.io/badge/LICENSE-1F2937?style=for-the-badge)](#license)

</div>

<br />

**PhishGuard** (`v0.6.0`) is a privacy-conscious Chrome Extension (**Manifest V3**) built with React, TypeScript, Vite, and Tailwind CSS. It combines deterministic URL/entropy analysis, public-suffix domain parsing, curated & custom brand impersonation detection, DOM/evasion telemetry, pre-click link & download protection, and opt-in public threat feeds inside a Security Operations Center (SOC) interface.

---

## How to Add PhishGuard to Chrome

### Option 1: Install from Source (Recommended)
**Prerequisites:** Node.js 18+ and npm.

```bash
# 1. Clone the repository
git clone https://github.com/harshitsharma-6854/phishguard.git
cd phishguard

# 2. Install dependencies and build the extension into dist/
npm install
npm run build
```

3. Open Google Chrome (or Brave / Edge / any Chromium browser) and go to `chrome://extensions`.
4. Turn **ON** **Developer mode** (toggle in the top-right corner).
5. Click **Load unpacked**.
6. Select the generated **`dist/`** folder inside the `phishguard` project directory (the folder containing `manifest.json`).
7. Click the **Extensions (puzzle piece)** icon in the Chrome toolbar and **Pin PhishGuard** for quick access.

### Option 2: Install from a Packaged ZIP Release (No Build Tools Needed)
1. Download and extract `phishguard-v0.6.0.zip` into a permanent folder (for example, `phishguard-extension/`).
2. Open `chrome://extensions` in Chrome and enable **Developer mode** (top-right).
3. Click **Load unpacked** and select the extracted folder containing `manifest.json`.
4. Refresh any already-open browser tabs so Chrome attaches PhishGuard's inspection script, then click the toolbar icon to scan or open the Dashboard.

> **Updating later:** Pull the latest changes (`git pull && npm run build`) or extract the new ZIP into the same folder, then click the **Reload** icon on PhishGuard inside `chrome://extensions`.

---

## Demo

### 1. SOC Security Operations Overview
<div align="center">
  <img src="assets/demo-dashboard.png" alt="PhishGuard SOC Dashboard Overview" width="100%" />
</div>

### 2. Website Forensic Analysis & Verified Security Checks
<div align="center">
  <img src="assets/demo-analysis.png" alt="PhishGuard Website Security Analysis" width="100%" />
</div>

### 3. Extension Popup Inspector & Quick Actions
<div align="center">
  <img src="assets/demo-popup.png" alt="PhishGuard Extension Popup Demo" width="380" />
</div>

### 4. Detection Modules & Threat Intelligence Matrix
<div align="center">
  <img src="assets/demo-modules.png" alt="PhishGuard Detection Modules and Threat Feeds" width="100%" />
</div>

### 5. Protection Policies, Portability & Privacy Audit
<div align="center">
  <img src="assets/demo-settings.png" alt="PhishGuard Settings and Protection Policies" width="100%" />
</div>

<br />

<div align="center">
  <img src="assets/demo-audit-modal.png" alt="PhishGuard Scoring Methodology and Live Privacy Audit Modal" width="100%" />
</div>

---

## Architecture Overview

### End-to-End Detection & Protection Pipeline

```mermaid
flowchart TD
    subgraph Browser["Chrome Browser Context"]
        NAV["webNavigation Monitor<br/>(BeforeNavigate / Completed / SPA)"]
        CTX["Right-Click Context Menu<br/>(Inspect Link Before Click)"]
        CS["Content Script (document_idle)<br/>DomObserver + Link & Submit Guards"]
        DL["Download Listener (Opt-in)<br/>chrome.downloads.onCreated"]
    end

    subgraph Worker["MV3 Background Service Worker"]
        RTR["Typed Message Router<br/>(Sender & Payload Validation)"]
        ORCH["Race-Safe ScanOrchestrator"]
    end

    subgraph Engines["Independent Detection Engines (Offline-First)"]
        URL["URL Analyzer<br/>Lexical · Entropy · IP · Punycode"]
        DOMN["Domain Analyzer<br/>Public Suffix · Opt-in RDAP & DoH"]
        BRND["Brand Impersonation<br/>Curated + Custom · Homoglyphs"]
        THRT["ThreatIntelRegistry<br/>Local Rules · Cached OpenPhish & URLhaus"]
        BEHV["BehaviorCorrelationEngine<br/>Forms · Iframes · Resources · Evasion"]
    end

    subgraph Scoring["Scoring & Persistence"]
        SCOR["ExplainableRiskScorer<br/>DedupeKeys · 0–100 Score · Confidence"]
        REPO["PhishGuardRepository<br/>chrome.storage.local (Coalesced)"]
    end

    subgraph Surfaces["User Protection Surfaces"]
        POP["Extension Popup<br/>Gauge · Quick Trust/Block · Checks"]
        DASH["SOC Dashboard & Audit Modal<br/>Overview · Forensics · Export JSON/CSV"]
        BANNER["Closed Shadow DOM Banner<br/>Alerts · Outbound Link & Submit Confirm"]
    end

    NAV --> ORCH
    CTX --> RTR
    CS <-->|Typed IPC| RTR
    DL --> ORCH
    RTR --> ORCH

    ORCH --> URL
    ORCH --> DOMN
    ORCH --> BRND
    ORCH --> THRT
    ORCH --> BEHV

    URL --> SCOR
    DOMN --> SCOR
    BRND --> SCOR
    THRT --> SCOR
    BEHV --> SCOR

    SCOR --> REPO
    REPO -->|storage.onChanged| POP
    REPO -->|storage.onChanged| DASH
    ORCH -->|High Risk| BANNER
```

### Project Directory Structure

```text
phishguard/
├── public/
│   ├── manifest.json               # Chrome Extension Manifest V3 (minimal permissions)
│   ├── icons/                      # Custom PhishGuard shield icons (16/32/48/128px)
│   └── _locales/                   # Chrome i18n catalogs (en, es)
├── src/
│   ├── analysis/
│   │   ├── url/                    # Lexical, Shannon entropy, IP, port, punycode, redirect checks
│   │   ├── domain/                 # Public-suffix parsing + opt-in RDAP & Cloudflare DoH adapters
│   │   └── brand/                  # Curated + custom brand catalog, RFC 3492 punycode, homoglyphs
│   ├── behavior/                   # Form, iframe, external resource, evasion & correlation engines
│   ├── background/                 # MV3 service worker, message router, ScanOrchestrator, alerts
│   ├── content/                    # Incremental MutationObserver, outbound link & strict submit guards, Shadow DOM banner
│   ├── downloads/                  # Opt-in executable / double-extension download risk inspector
│   ├── navigation/                 # chrome.webNavigation listener & redirect burst analyzer
│   ├── scoring/                    # ExplainableRiskScorer, Verified Checks & single-site JSON exporter
│   ├── threat-intel/               # Local user rules, OpenPhish/URLhaus adapters, bounded cache & alarms
│   ├── portability/                # Versioned rules, custom brands & audit log JSON/CSV import/export
│   ├── storage/                    # Serialized chrome.storage.local repository & visit coalescing
│   ├── popup/                      # Compact Tactical SOC popup UI
│   ├── dashboard/                  # Multi-view Security Operations Console & Live Audit Modal
│   ├── settings/                   # Protection policies, feeds, custom brands & portability controls
│   ├── components/                 # Shared SOC UI cards, RiskGauge, charts & WebsiteAnalysisView
│   └── shared/                     # Strict TypeScript contracts, URL sanitization, i18n & message guards
├── scripts/                        # Manifest verification & reproducible ZIP release packager
├── tests/
│   ├── unit/                       # 15 Vitest suites (91 tests)
│   └── e2e/                        # Playwright Chromium extension integration suite (6 tests)
└── docs/                           # Chrome Web Store listing & privacy checklist
```

### Module Matrix

| Layer | Location | Purpose | Offline Capable? |
| --- | --- | --- | --- |
| **Background & Orchestration** | `src/background/` | MV3 service worker, message router, race-safe `ScanOrchestrator`, deduplicated `NotificationService` | Yes |
| **Navigation Monitoring** | `src/navigation/` | `chrome.webNavigation` lifecycle observer (`onBeforeNavigate`, `onCommitted`, `onCompleted`, `onHistoryStateUpdated`) & redirect burst analyzer | Yes |
| **Content & Active Protection** | `src/content/` | Incremental `MutationObserver` (`DynamicDomMonitor`), privacy-safe structural extractor, outbound link pre-check, strict submit guard, closed Shadow DOM banner | Yes |
| **Behavior Analyzers & Correlation** | `src/behavior/` | Form destination, iframe visibility/origin, external resource origin/mixed-content, `<title>` brand mismatch, clickjacking/clipboard/action evasion & `BehaviorCorrelationEngine` | Yes |
| **URL, Domain & Brand Engines** | `src/analysis/` | Lexical/entropy/IP/port/punycode URL engine, public-suffix domain parser, curated + custom user protected brands, RFC 3492 punycode + Unicode homoglyphs; opt-in RDAP & Cloudflare DoH | Yes (except opt-in RDAP / DoH) |
| **Download Risk Guard** | `src/downloads/` | Optional `chrome.downloads` metadata inspection (double-extension `.pdf.exe`, HTTP/IP executables, High Risk origin alerts) | Yes |
| **Threat Intelligence & Scheduling** | `src/threat-intel/` | Local user allowlist/blocklist adapter, `OpenPhishAdapter`, `UrlhausAdapter`, bounded `ThreatFeedCacheStore`, `ScheduledRefreshManager` (`chrome.alarms`, opt-in, disabled by default) | Local rules & cached feeds work offline; refresh requires internet |
| **Explainable Risk Scoring** | `src/scoring/` | Signal deduplication (`dedupeKey`), configurable weights, separated risk score (0–100) vs. confidence, honest `Not Evaluated` state | Yes |
| **Data Portability** | `src/portability/` | Versioned (`schemaVersion: 1`) allowlist/blocklist & scan audit-log JSON/CSV export/import with validation, preview, merge/replace | Yes |
| **Storage & UI** | `src/storage/`, `src/popup/`, `src/dashboard/`, `src/settings/` | `chrome.storage.local` repository, SOC Popup, Dashboard, Options page, dismissed-warning management | Yes |

---

## External Threat Intelligence Providers & Official Terms

External threat intelligence is **disabled by default** (`externalThreatIntelOptIn: false`) and uses Chrome `optional_host_permissions` requested only upon explicit user action.

### 1. OpenPhish Community Feed
- **Official Endpoint:** `https://openphish.com/feed.txt`
- **Documentation:** [https://openphish.com/phishing_feeds.html](https://openphish.com/phishing_feeds.html)
- **Authentication:** None required.
- **Format & Cadence:** Plain-text URL list (12-hour update cadence).
- **Terms & Restrictions:** **Non-commercial use only** per OpenPhish Terms of Use; commercial/automated product deployments require a commercial OpenPhish license.
- **Privacy Behavior:** PhishGuard downloads the public feed into `chrome.storage.local` on user-initiated refresh and matches visited URLs **strictly locally**. No browsed URLs or user data are sent to OpenPhish.

### 2. abuse.ch URLhaus
- **Official API & Documentation:** [https://urlhaus-api.abuse.ch/](https://urlhaus-api.abuse.ch/)
- **Auth-Key Portal:** [https://auth.abuse.ch/](https://auth.abuse.ch/)
- **Authentication:** **Mandatory user-supplied `Auth-Key`** (`Auth-Key` HTTP header). PhishGuard never bundles or hardcodes API keys.
- **Endpoints Used:**
  - `GET https://urlhaus-api.abuse.ch/v1/urls/recent/` (5-minute minimum polling cooldown, downloaded into local cache).
  - Optional domain-only fallback `POST https://urlhaus-api.abuse.ch/v1/host/` (sends **only** the hostname/registrable domain, never paths or query strings).
- **Terms & Restrictions:** Free for security researchers and non-commercial fair use; commercial usage requires an abuse.ch commercial subscription.

### 3. Opt-In RDAP & DNS-over-HTTPS (DoH) Lookups
- **RDAP Endpoint:** `https://rdap.org/domain/<registrableDomain>` (disabled by default; transmits only normalized ASCII registrable domain).
- **DoH Endpoint:** `https://cloudflare-dns.com/dns-query` (`dohEnrichmentEnabled: false` by default; optional host permission; queries only hostname for A and MX records).

---

## Permissions & Justification

| Permission | Type | Justification |
| --- | --- | --- |
| `storage` | Required | Persists user settings, local allowlist/blocklist rules, scan audit history, threat feed caches, and dismissed warning origins in `chrome.storage.local`. |
| `activeTab` | Required | Allows the Popup to inspect the active tab URL when opened by the user. |
| `webNavigation` | Required | Observes top-level HTTP/HTTPS navigations, SPA state updates, and redirect qualifiers without requesting `history`, `cookies`, or `tabs`. |
| `notifications` | Required | Displays deduplicated browser notifications for high-risk detections when `highRiskAlertsEnabled` is enabled. |
| `alarms` | Required | Runs optional user-enabled scheduled feed refreshes (`12h` OpenPhish / `15m` URLhaus) cleanly across MV3 service worker restarts. Disabled by default. |
| `contextMenus` | Required | Registers **"Inspect link with PhishGuard"** on hyperlinks for pre-click URL, domain, brand, and cached threat-feed checks. |
| `downloads` | `optional_permissions` | Requested only when the user enables **Download risk guard** in Settings to inspect downloaded filenames and origin URLs locally. |
| `https://openphish.com/*` | `optional_host_permissions` | Requested only when the user opts in to OpenPhish Community Feed refresh. |
| `https://urlhaus-api.abuse.ch/*` | `optional_host_permissions` | Requested only when the user opts in to abuse.ch URLhaus refresh. |
| `https://cloudflare-dns.com/*` | `optional_host_permissions` | Requested only when the user opts in to DNS-over-HTTPS (DoH) hostname resolution checks. |

---

## Cache, Freshness & Scoring Semantics

- **Cache Freshness States:** `fresh`, `stale`, `expired`, `empty`.
- **Failure Recovery:** Failed updates, HTTP errors, timeouts, or `429` rate-limit responses never overwrite an existing valid cache; they record `lastError` / `rateLimitedUntil` while preserving cached indicators.
- **Honest Reputation:** Lookup failures, expired caches, and unconfigured providers return `unavailable`—never `not_listed` or `Safe`.
- **URL vs. Domain Match:** Exact URL matches and registrable-domain-only matches are labeled separately (`exact_url` vs. `domain`) and deduplicated via canonical `dedupeKey`s (`threat-intel:url-reputation`, `threat-intel:domain-reputation`).

---

## Import / Export Schemas

### Allowlist & Blocklist Rules (`schemaVersion: 1`)
```json
{
  "schemaVersion": 1,
  "exportedAt": "2026-12-15T12:00:00.000Z",
  "exportType": "combined",
  "rules": [
    { "ruleType": "allowlist", "domain": "example.com", "createdAt": "..." },
    { "ruleType": "blocklist", "domain": "suspicious.example", "createdAt": "..." }
  ]
}
```
- Rejects invalid JSON, unsupported `schemaVersion`, oversized files (`> 512 KB` or `> 2000` entries), dangerous URI schemes (`javascript:`, `data:`, `vbscript:`, `file:`), and malformed domains.
- Defaults to **Merge**; **Replace** requires explicit user confirmation.

### Custom Protected Brands (`schemaVersion: 1`)
- Export/import JSON format supporting custom brand display names, IDN-normalized ASCII `officialDomain`, legitimate `commonVariants`, `aliases`, `description`, and `enabled` flags.
- Rejects IP literals, dangerous URI schemes, malformed hostnames, duplicates, and entries beyond the 50-brand cap without mutating the built-in curated brand catalog.

### Scan Audit Log (`schemaVersion: 1`)
- Supports **JSON** (with preview & merge deduplication by record ID and fingerprint) and **CSV** (with formula-injection neutralization).
- Strips query parameters and fragments on export, honors `anonymizeLocalHistoryUrl`, omits `tabId` and provider secrets, and marks imported entries with `importedHistorical: true`.

---

## Setup, Build & Testing

```bash
# 1. Install dependencies
npm install

# 2. Type-check, build unpacked MV3 extension in dist/, and verify manifest
npm run build

# 3. Run Vitest unit test suite
npm test

# 4. Run Playwright Chromium extension E2E suite (uses local fixtures & mocked feeds)
npm run test:e2e

# 5. Package verified Chrome Web Store upload archive into release/phishguard-v0.6.0.zip
npm run package:release
```

For full Chrome Web Store listing copy, privacy disclosures, and submission checklists, see [docs/CHROME_WEB_STORE_RELEASE.md](docs/CHROME_WEB_STORE_RELEASE.md).

---

## Known Limitations

- Chrome Manifest V3 does not expose raw X.509 SSL/TLS certificate chains to extensions; PhishGuard reports URL transport scheme (`https` vs. `http`) only.
- `chrome.webNavigation` exposes redirect qualifiers (`server_redirect` / `client_redirect`) rather than raw HTTP `Location` headers.
- Scheduled background feed refresh (`chrome.alarms`) is disabled by default (`scheduledRefreshEnabled: false`) and executes only when `externalThreatIntelOptIn` and provider toggles/keys are enabled.
- Built-in public suffix and brand catalogs cover curated subsets rather than the full Mozilla Public Suffix List (custom brands expand organization-specific monitoring).

---

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
