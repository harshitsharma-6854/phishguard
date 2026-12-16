export type TransportProtocol = 'https' | 'http' | 'other';

export type AssessmentState = 'not_evaluated' | 'partial' | 'evaluated';

export type RiskVerdict = 'not_evaluated' | 'low' | 'moderate' | 'elevated' | 'high';

export type ModuleId =
  | 'url-analysis'
  | 'domain-intelligence'
  | 'brand-impersonation'
  | 'threat-intel'
  | 'page-signals'
  | 'risk-scoring';

export type ModuleLifecycleState =
  | 'ready'
  | 'foundation_stub'
  | 'unconfigured'
  | 'disabled'
  | 'error';

export type SignalSeverity = 'info' | 'low' | 'medium' | 'high';

export interface DetectionSignal {
  id: string;
  moduleId: ModuleId;
  category: 'url' | 'domain' | 'brand' | 'threat-intel' | 'dom-structure';
  severity: SignalSeverity;
  weight: number;
  scoreImpact: number;
  /**
   * Optional per-signal evidence strength / confidence (0..100).
   */
  confidence?: number;
  /**
   * Optional canonical key used by ExplainableRiskScorer to prevent duplicate
   * counting when independent modules observe the same underlying indicator.
   */
  dedupeKey?: string;
  title: string;
  explanation: string;
  evidence?: Record<string, string | number | boolean>;
}

export interface ModuleExecutionSummary {
  moduleId: ModuleId;
  displayName: string;
  lifecycle: ModuleLifecycleState;
  executedAt: number;
  durationMs: number;
  summary: string;
}

export interface FormSecuritySnapshot {
  totalForms: number;
  passwordFormCount: number;
  externalFormActionCount: number;
  crossRegistrableDomainFormCount: number;
  httpFormActionCount: number;
  unusualFormActionCount: number;
  dynamicallyInsertedFormCount: number;
}

export interface IframeSecuritySnapshot {
  totalIframes: number;
  sameDomainIframeCount: number;
  thirdPartyIframeCount: number;
  hiddenIframeCount: number;
  hiddenThirdPartyIframeCount: number;
  suspiciousSchemeIframeCount: number;
  dynamicallyInsertedIframeCount: number;
}

export interface ExternalResourceSnapshot {
  externalScriptCount: number;
  externalStylesheetCount: number;
  externalIframeResourceCount: number;
  mixedContentResourceCount: number;
  uniqueExternalOrigins: string[];
}

export interface NavigationBehaviorSnapshot {
  observedRedirectCount: number;
  crossDomainTransitionCount: number;
  spaNavigationCount: number;
  rapidNavigationDetected: boolean;
  lastTransitionQualifiers: string[];
}

export interface BehaviorCorrelationSnapshot {
  evaluated: boolean;
  correlatedFindingCount: number;
  summary: string;
}

export interface EvasionBehaviorSnapshot {
  titleBrandMismatchCandidate: string | null;
  transparentOverlayCount: number;
  blobOrDataFormCount: number;
  clipboardHijackDetected: boolean;
  formActionRewritten: boolean;
}

export interface ActiveProtectionStatus {
  warningBannerTriggered: boolean;
  browserNotificationSent: boolean;
  evaluatedAt: number;
}

export interface BehaviorTelemetry {
  forms: FormSecuritySnapshot;
  iframes: IframeSecuritySnapshot;
  resources: ExternalResourceSnapshot;
  evasion?: EvasionBehaviorSnapshot;
  navigation?: NavigationBehaviorSnapshot;
  correlation?: BehaviorCorrelationSnapshot;
  protection?: ActiveProtectionStatus;
}

export interface PageSignals {
  origin: string;
  protocol: TransportProtocol;
  collectedAt: number;
  formCount: number;
  hasPasswordInput: boolean;
  externalFormActionCount: number;
  iframeCount: number;
  hiddenIframeCount: number;
  externalLinkCount: number;
  totalLinkCount: number;
  behavior?: BehaviorTelemetry;
  note: string;
}

export interface RiskFactorContribution {
  signalId: string;
  moduleId: ModuleId;
  title: string;
  weight: number;
  rawImpact: number;
  weightedContribution: number;
  explanation: string;
}

export interface UrlTelemetrySnapshot {
  port: string;
  pathname: string;
  pathDepth: number;
  queryParamCount: number;
  hasPunycodeLabel: boolean;
  queryParametersStripped: boolean;
  urlLength?: number;
  domainLength?: number;
  shannonEntropy?: number;
  subdomainCount?: number;
}

export interface DomainTelemetrySnapshot {
  labels: string[];
  labelCount: number;
  subdomainCount: number;
  tld: string;
  isIpLiteral: boolean;
  tlsCertificateInspectionSupported: false;
  registrableDomain?: string;
  publicSuffix?: string;
  rdapStatus?: 'disabled' | 'ok' | 'unavailable' | 'timeout' | 'error';
  domainAgeDays?: number | null;
  registrationDate?: string | null;
  dohStatus?: 'disabled' | 'ok' | 'unavailable' | 'timeout' | 'error';
  dohResolvedIpCount?: number;
  dohHasMx?: boolean;
}

export type ThreatReputationVerdict =
  | 'malicious'
  | 'not_listed'
  | 'unknown'
  | 'unavailable'
  | 'stale';

export type ThreatMatchType = 'exact_url' | 'domain' | 'none';

export type FeedFreshness = 'fresh' | 'stale' | 'expired' | 'empty' | 'live_api';

export type ProviderHealthState =
  | 'connected'
  | 'disabled_by_user'
  | 'not_configured'
  | 'updating'
  | 'available'
  | 'stale'
  | 'temporarily_unavailable'
  | 'error';

export interface ThreatProviderOutcome {
  providerId: string;
  providerName: string;
  status: 'unconfigured' | 'no_match' | 'matched' | 'error';
  reputation?: ThreatReputationVerdict;
  matchType?: ThreatMatchType;
  freshness?: FeedFreshness;
  feedTimestamp?: number | null;
  lookupTimestamp?: number;
  matchCount: number;
  note: string;
}

export interface DismissedWarningEntry {
  origin: string;
  dismissedAt: number;
}

export interface ExplainableAssessment {
  id: string;
  url: string;
  origin: string;
  hostname: string;
  protocol: TransportProtocol;
  tabId?: number;
  evaluatedAt: number;
  assessmentState: AssessmentState;
  verdict: RiskVerdict;
  /**
   * Null when detection analyzers are not yet active and have not
   * produced a risk evaluation. Never fabricated or hardcoded.
   */
  score: number | null;
  confidence?: number | null;
  summary: string;
  signals: DetectionSignal[];
  contributions: RiskFactorContribution[];
  moduleSummaries: ModuleExecutionSummary[];
  pageSignals: PageSignals | null;
  urlMetadata?: UrlTelemetrySnapshot;
  domainMetadata?: DomainTelemetrySnapshot;
  threatIntelResults?: ThreatProviderOutcome[];
  behaviorTelemetry?: BehaviorTelemetry;
  officialBrandName?: string | null;
  userAllowlisted?: boolean;
  importedHistorical?: boolean;
  limitations: string[];
}

export interface EnabledThreatProviders {
  openphish: boolean;
  urlhaus: boolean;
}

export interface ExtensionSettings {
  navigationMonitoringEnabled: boolean;
  contentInspectionEnabled: boolean;
  autoScanOnNavigation: boolean;
  stripQueryParams: boolean;
  anonymizeLocalHistoryUrl: boolean;
  localRulesEnabled: boolean;
  rdapEnrichmentEnabled: boolean;
  externalThreatIntelOptIn: boolean;
  scheduledRefreshEnabled: boolean;
  enabledThreatProviders: EnabledThreatProviders;
  showBadgeVerdict: boolean;
  highRiskAlertsEnabled: boolean;
  outboundLinkGuardEnabled?: boolean;
  downloadGuardEnabled?: boolean;
  dohEnrichmentEnabled?: boolean;
  strictSubmitGuardEnabled?: boolean;
  maxHistoryEntries: number;
}

export interface DownloadRiskRecord {
  id: string;
  filename: string;
  hostname: string;
  protocol: TransportProtocol;
  verdict: RiskVerdict;
  reasons: string[];
  evaluatedAt: number;
}

export interface CustomBrandEntry {
  id: string;
  brandName: string;
  officialDomain: string;
  commonVariants: string[];
  aliases: string[];
  description?: string;
  enabled: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface UserRuleLists {
  allowlist: string[];
  blocklist: string[];
}

export type ScanHistoryEntry = ExplainableAssessment;

export type ImplementationStage = 'implemented' | 'partial' | 'not_implemented';

export interface ModuleDescriptor {
  id: ModuleId;
  name: string;
  layer: 'analysis' | 'intelligence' | 'content' | 'scoring';
  lifecycle: ModuleLifecycleState;
  implementationStage?: ImplementationStage;
  description: string;
  implementedCapabilities?: string[];
  pendingCapabilities?: string[];
  phase2Plan: string;
}

export interface ThreatProviderStatus {
  id: string;
  name: string;
  lifecycle: ModuleLifecycleState;
  requiresApiKey: boolean;
  configured: boolean;
  enabled?: boolean;
  privacyMode: string;
  description: string;
  healthState?: ProviderHealthState;
  lastSuccessfulUpdate?: number | null;
  lastAttemptedUpdate?: number | null;
  feedFreshness?: FeedFreshness;
  cachedIndicatorCount?: number;
  lastRefreshOutcome?: string | null;
  lastError?: string | null;
  rateLimitedUntil?: number | null;
  nextScheduledRefresh?: number | null;
  scheduledCadenceMinutes?: number | null;
  documentationUrl?: string;
  usageRestriction?: string;
}
