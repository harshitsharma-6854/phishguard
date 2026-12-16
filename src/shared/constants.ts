import type { ExtensionSettings, ModuleDescriptor, UserRuleLists } from './types';

export const APP_NAME = 'PhishGuard';
export const APP_TAGLINE = 'Browse Smart. Stay Protected.';
export const APP_SUBTITLE = 'Website Security Scanner';
export const APP_VERSION = '0.6.0';
export const APP_PHASE = 'Phase 6 – Intelligent Automation, Custom Brands & Release Readiness';

export const INSPECTABLE_PROTOCOLS = new Set(['http:', 'https:']);

export const CHROME_TLS_LIMITATION_NOTE =
  'Chrome Manifest V3 does not expose raw X.509 SSL/TLS certificate details to extensions. PhishGuard only observes the URL transport scheme (https vs. http).';

export const PHASE_1_SCOPE_LIMITATION_NOTE =
  'Detection Scope: Local lexical, domain, brand impersonation, and behavioral DOM checks run offline. External threat intelligence (OpenPhish Community Feed and user-keyed abuse.ch URLhaus) runs only when explicitly opted in.';

export const DEFAULT_SETTINGS: ExtensionSettings = {
  navigationMonitoringEnabled: true,
  contentInspectionEnabled: true,
  autoScanOnNavigation: true,
  stripQueryParams: true,
  anonymizeLocalHistoryUrl: false,
  localRulesEnabled: true,
  rdapEnrichmentEnabled: false,
  externalThreatIntelOptIn: false,
  scheduledRefreshEnabled: false,
  enabledThreatProviders: {
    openphish: true,
    urlhaus: false,
  },
  showBadgeVerdict: true,
  highRiskAlertsEnabled: true,
  outboundLinkGuardEnabled: true,
  downloadGuardEnabled: false,
  dohEnrichmentEnabled: false,
  strictSubmitGuardEnabled: false,
  maxHistoryEntries: 50,
};

export const DEFAULT_USER_RULES: UserRuleLists = {
  allowlist: [],
  blocklist: [],
};

export const MODULE_CATALOG: ModuleDescriptor[] = [
  {
    id: 'url-analysis',
    name: 'URL Analyzer',
    layer: 'analysis',
    lifecycle: 'ready',
    implementationStage: 'implemented',
    description:
      'Performs lexical, Shannon entropy, IP-literal, port, encoding, punycode, redirect-parameter, and URL structure analysis.',
    implementedCapabilities: [
      'URL & domain length, subdomain depth, and port checks',
      'Shannon entropy & encoding obfuscation analysis',
      'IPv4/IPv6/hex/integer IP-address URL detection',
      'Punycode (xn--), Unicode IDN, @-authority, and redirect query detection',
    ],
    pendingCapabilities: [
      'Optional ML feature export in later phases',
    ],
    phase2Plan:
      'Active in Phase 3.',
  },
  {
    id: 'domain-intelligence',
    name: 'Domain Analyzer',
    layer: 'intelligence',
    lifecycle: 'ready',
    implementationStage: 'implemented',
    description:
      'Public-suffix-aware registrable domain parser, subdomain/TLD analyzer, and opt-in RDAP domain age enrichment adapter.',
    implementedCapabilities: [
      'Public-suffix-aware registrable domain (eTLD+1) parsing',
      'Subdomain depth, hyphenation, and high-abuse TLD context checks',
      'Opt-in RDAP domain registration lookup with caching & timeout handling',
    ],
    pendingCapabilities: [
      'X.509 SSL/TLS inspection (unsupported by Chrome MV3 APIs)',
    ],
    phase2Plan:
      'Active in Phase 3 with opt-in RDAP enrichment.',
  },
  {
    id: 'brand-impersonation',
    name: 'Brand Impersonation Analyzer',
    layer: 'analysis',
    lifecycle: 'ready',
    implementationStage: 'implemented',
    description:
      'Curated brand catalog with RFC 3492 punycode decoding, Unicode homoglyph skeletons, leetspeak normalization, and Damerau-Levenshtein matching.',
    implementedCapabilities: [
      'Curated protected brand catalog & official domain allow-matching',
      'Unicode homoglyph, mixed-script, and punycode decoding',
      'Damerau-Levenshtein lookalike & character substitution checks',
      'Subdomain impersonation & combo-squatting distinction',
    ],
    pendingCapabilities: [
      'Visual logo/favicon perceptual matching (future phase)',
    ],
    phase2Plan:
      'Active in Phase 3.',
  },
  {
    id: 'threat-intel',
    name: 'Threat Intelligence',
    layer: 'intelligence',
    lifecycle: 'ready',
    implementationStage: 'implemented',
    description:
      'Pluggable ThreatIntelRegistry combining local user allowlist/blocklist rules with opt-in OpenPhish Community Feed and user-keyed abuse.ch URLhaus caching and health monitoring.',
    implementedCapabilities: [
      'Local user allowlist & blocklist matching',
      'Opt-in OpenPhish Community Feed download, validation & local matching',
      'Opt-in abuse.ch URLhaus recent feed & domain-only lookup (Auth-Key)',
      'Bounded cache freshness, rate-limit backoff & provider health tracking',
    ],
    pendingCapabilities: [],
    phase2Plan:
      'Active in Phase 5.',
  },
  {
    id: 'page-signals',
    name: 'Page Analyzer',
    layer: 'content',
    lifecycle: 'ready',
    implementationStage: 'implemented',
    description:
      'Behavioral DOM observer analyzing form actions, iframe visibility/origins, external resource origins, and debounced MutationObserver changes without reading input values.',
    implementedCapabilities: [
      'Form action destination, cross-registrable-domain & HTTP password checks',
      'Iframe visibility, origin classification & dynamic insertion tracking',
      'External script/stylesheet/iframe origin & mixed-content inspection',
      'Debounced MutationObserver with SPA-safe cleanup',
    ],
    pendingCapabilities: [],
    phase2Plan:
      'Active in Phase 4.',
  },
  {
    id: 'risk-scoring',
    name: 'Risk Engine',
    layer: 'scoring',
    lifecycle: 'ready',
    implementationStage: 'implemented',
    description:
      'Weighted signal aggregator with behavioral correlation, evidence deduplication, separate risk score vs. confidence, and active protection triggers.',
    implementedCapabilities: [
      'Behavioral + lexical + brand signal correlation & deduplication',
      'Configurable weights & 0–100 bounded normalization',
      'Separate risk score and evidence-corroboration confidence',
      'Shadow DOM high-risk warning banner & deduplicated notifications',
    ],
    pendingCapabilities: [],
    phase2Plan:
      'Active in Phase 4.',
  },
];
