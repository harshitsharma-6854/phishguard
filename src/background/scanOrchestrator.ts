import { BrandImpersonationAnalyzer } from '@/analysis/brand/brandAnalyzer';
import { toCustomBrandCatalogEntries } from '@/analysis/brand/customBrands';
import type { BrandImpersonationMetadata } from '@/analysis/brand/types';
import type { ModuleExecutionResult } from '@/analysis/common';
import { DohDomainProvider } from '@/analysis/domain/dohProvider';
import { DomainIntelligenceAnalyzer } from '@/analysis/domain/domainAnalyzer';
import { RdapDomainProvider } from '@/analysis/domain/rdapProvider';
import type { DomainEnrichmentProvider, DomainIntelligenceMetadata } from '@/analysis/domain/types';
import type { UrlStructuralMetadata } from '@/analysis/url/types';
import { UrlAnalyzer } from '@/analysis/url/urlAnalyzer';
import { BehaviorCorrelationEngine } from '@/behavior/behaviorCorrelationEngine';
import { NavigationBehaviorAnalyzer } from '@/navigation/navigationBehaviorAnalyzer';
import type { NavigationEventRecord } from '@/navigation/types';
import { ExplainableRiskScorer } from '@/scoring/riskScorer';
import {
  CHROME_TLS_LIMITATION_NOTE,
  MODULE_CATALOG,
  PHASE_1_SCOPE_LIMITATION_NOTE,
} from '@/shared/constants';
import type {
  BehaviorTelemetry,
  DetectionSignal,
  ExplainableAssessment,
  ModuleDescriptor,
  ModuleExecutionSummary,
  PageSignals,
  ThreatProviderStatus,
} from '@/shared/types';
import { isInspectableUrl, parseUrlSafely, sanitizeUrlForPrivacy } from '@/shared/urlUtils';
import type { PhishGuardRepository } from '@/storage/repository';
import { createThreatIntelRegistry } from '@/threat-intel/providers/providerRegistry';
import { ThreatIntelRegistry, type AggregatedThreatLookup } from '@/threat-intel/registry';
import {
  type AlarmsApiAdapter,
  ScheduledRefreshManager,
} from '@/threat-intel/scheduledRefresh';
import { NotificationService } from './notificationService';

export interface ScanRequest {
  rawUrl: string;
  tabId?: number;
  pageSignals?: PageSignals | null;
  collectDomSignals?: boolean;
  recordInHistory?: boolean;
  skipNetworkEnrichment?: boolean;
}

export interface OrchestratorOptions {
  threatIntelRegistry?: ThreatIntelRegistry;
  rdapProvider?: DomainEnrichmentProvider;
  navigationBehavior?: NavigationBehaviorAnalyzer;
  notificationService?: NotificationService;
  fetchFn?: typeof fetch;
  nowFn?: () => number;
  allowUrlhausLiveHostLookup?: boolean;
  permissionCheckFn?: (originPattern: string) => Promise<boolean>;
  alarms?: AlarmsApiAdapter | null;
}

export function createDefaultThreatIntelRegistry(
  repository: PhishGuardRepository,
  options: Omit<OrchestratorOptions, 'threatIntelRegistry' | 'rdapProvider' | 'navigationBehavior' | 'notificationService'> = {},
): ThreatIntelRegistry {
  const { registry } = createThreatIntelRegistry({
    repository,
    storageAdapter: repository.getStorageAdapter(),
    fetchFn: options.fetchFn,
    nowFn: options.nowFn,
    allowUrlhausLiveHostLookup: options.allowUrlhausLiveHostLookup,
    permissionCheckFn: options.permissionCheckFn,
  });
  return registry;
}

export class ScanOrchestrator {
  private readonly urlAnalyzer = new UrlAnalyzer();
  private readonly domainAnalyzer: DomainIntelligenceAnalyzer;
  private readonly brandAnalyzer = new BrandImpersonationAnalyzer();
  private readonly behaviorCorrelation = new BehaviorCorrelationEngine();
  private readonly scorer = new ExplainableRiskScorer();
  private readonly threatIntelRegistry: ThreatIntelRegistry;
  private readonly navigationBehavior: NavigationBehaviorAnalyzer;
  private readonly notificationService: NotificationService;
  private readonly scheduledRefresh: ScheduledRefreshManager;
  private readonly tabScanSequence = new Map<number, number>();

  constructor(
    private readonly repository: PhishGuardRepository,
    threatIntelRegistryOrOptions?: ThreatIntelRegistry | OrchestratorOptions,
  ) {
    if (threatIntelRegistryOrOptions instanceof ThreatIntelRegistry) {
      this.threatIntelRegistry = threatIntelRegistryOrOptions;
      this.domainAnalyzer = new DomainIntelligenceAnalyzer(
        new RdapDomainProvider({ enabled: true }),
      );
      this.navigationBehavior = new NavigationBehaviorAnalyzer();
      this.notificationService = new NotificationService();
    } else {
      this.threatIntelRegistry =
        threatIntelRegistryOrOptions?.threatIntelRegistry ??
        createDefaultThreatIntelRegistry(repository, threatIntelRegistryOrOptions);
      this.domainAnalyzer = new DomainIntelligenceAnalyzer(
        threatIntelRegistryOrOptions?.rdapProvider ??
          new RdapDomainProvider({ enabled: true }),
        new DohDomainProvider({
          enabled: true,
          fetchFn: threatIntelRegistryOrOptions?.fetchFn,
          nowFn: threatIntelRegistryOrOptions?.nowFn,
          permissionCheckFn: threatIntelRegistryOrOptions?.permissionCheckFn
            ? () =>
                threatIntelRegistryOrOptions.permissionCheckFn!(
                  'https://cloudflare-dns.com/*',
                )
            : undefined,
        }),
      );
      this.navigationBehavior =
        threatIntelRegistryOrOptions?.navigationBehavior ??
        new NavigationBehaviorAnalyzer();
      this.notificationService =
        threatIntelRegistryOrOptions?.notificationService ??
        new NotificationService();
    }

    this.scheduledRefresh = new ScheduledRefreshManager({
      repository,
      registry: this.threatIntelRegistry,
      alarms:
        threatIntelRegistryOrOptions instanceof ThreatIntelRegistry
          ? undefined
          : threatIntelRegistryOrOptions?.alarms,
      nowFn:
        threatIntelRegistryOrOptions instanceof ThreatIntelRegistry
          ? undefined
          : threatIntelRegistryOrOptions?.nowFn,
    });
  }

  getModuleDescriptors(): ModuleDescriptor[] {
    return MODULE_CATALOG;
  }

  async getThreatProviderStatuses(): Promise<ThreatProviderStatus[]> {
    return this.scheduledRefresh.getEnrichedStatuses();
  }

  async refreshThreatFeeds(providerId?: string): Promise<ThreatProviderStatus[]> {
    return this.scheduledRefresh.triggerRefresh(providerId, true);
  }

  async clearThreatCaches(providerId?: string): Promise<ThreatProviderStatus[]> {
    await this.threatIntelRegistry.clearCaches(providerId);
    return this.scheduledRefresh.getEnrichedStatuses();
  }

  async syncScheduledRefreshes(): Promise<void> {
    await this.scheduledRefresh.syncAlarms();
  }

  async handleRefreshAlarm(alarmName: string): Promise<boolean> {
    return this.scheduledRefresh.handleAlarm(alarmName);
  }

  recordNavigationEvent(event: NavigationEventRecord): void {
    this.navigationBehavior.recordEvent(event);
  }

  invalidateTabScans(tabId: number): void {
    const next = (this.tabScanSequence.get(tabId) ?? 0) + 1;
    this.tabScanSequence.set(tabId, next);
  }

  clearTabState(tabId: number): void {
    this.tabScanSequence.delete(tabId);
    this.navigationBehavior.clearTab(tabId);
    this.notificationService.clearTab(tabId);
  }

  private beginTabScan(tabId: number | undefined): number | null {
    if (typeof tabId !== 'number' || tabId < 0) {
      return null;
    }
    const next = (this.tabScanSequence.get(tabId) ?? 0) + 1;
    this.tabScanSequence.set(tabId, next);
    return next;
  }

  private isTabScanStale(tabId: number | undefined, token: number | null): boolean {
    if (typeof tabId !== 'number' || token === null) {
      return false;
    }
    return this.tabScanSequence.get(tabId) !== token;
  }

  async scanUrl(request: ScanRequest): Promise<ExplainableAssessment> {
    if (!isInspectableUrl(request.rawUrl)) {
      throw new Error(
        'Only HTTP and HTTPS web pages can be inspected by PhishGuard.',
      );
    }

    const parsedUrl = parseUrlSafely(request.rawUrl);
    if (!parsedUrl) {
      throw new Error('Unable to parse URL.');
    }

    const scanToken = this.beginTabScan(request.tabId);
    const settings = await this.repository.getSettings();
    const evaluatedAt = Date.now();
    const fallbackSanitized = sanitizeUrlForPrivacy(
      parsedUrl.toString(),
      settings.stripQueryParams,
    );
    const fallbackHostname = parsedUrl.hostname.toLowerCase();

    // 1. URL Intelligence Analysis
    const urlResult = await runSafely<ModuleExecutionResult<UrlStructuralMetadata>>(
      () =>
        this.urlAnalyzer.analyze({
          rawUrl: parsedUrl.toString(),
          stripQueryParams: settings.stripQueryParams,
        }),
      {
        moduleId: 'url-analysis',
        displayName: 'URL Analyzer',
        lifecycle: 'error',
        durationMs: 0,
        summary: 'URL analyzer encountered an internal error; skipped safely.',
        metadata: {
          valid: true,
          sanitizedUrl: fallbackSanitized,
          protocol: parsedUrl.protocol === 'https:' ? 'https' : 'http',
          hostname: fallbackHostname,
          registrableDomain: fallbackHostname,
          port: parsedUrl.port,
          pathname: parsedUrl.pathname,
          pathDepth: 0,
          queryParamCount: 0,
          hasPunycodeLabel: false,
          hasUnicodeHostname: false,
          urlLength: parsedUrl.toString().length,
          domainLength: fallbackHostname.length,
          subdomainCount: 0,
          shannonEntropy: 0,
          isIpAddress: false,
        },
        signals: [],
      },
    );

    // 2. Domain Intelligence Analysis
    const domainResult = await runSafely<ModuleExecutionResult<DomainIntelligenceMetadata>>(
      () =>
        this.domainAnalyzer.analyze({
          hostname: urlResult.metadata.hostname,
          rdapEnabled:
            Boolean(settings.rdapEnrichmentEnabled) && !request.skipNetworkEnrichment,
          dohEnabled:
            Boolean(settings.dohEnrichmentEnabled) && !request.skipNetworkEnrichment,
        }),
      {
        moduleId: 'domain-intelligence',
        displayName: 'Domain Analyzer',
        lifecycle: 'error',
        durationMs: 0,
        summary: 'Domain analyzer encountered an error; skipped safely.',
        metadata: {
          hostname: urlResult.metadata.hostname,
          labels: [],
          labelCount: 0,
          subdomainCount: 0,
          tld: '',
          publicSuffix: '',
          registrableDomain: urlResult.metadata.hostname,
          isIpLiteral: false,
          isObfuscatedIp: false,
          isLoopbackOrLocal: false,
          tlsCertificateInspectionSupported: false,
          rdapStatus: 'error',
          registrationDate: null,
          domainAgeDays: null,
        },
        signals: [],
      },
    );

    // 3. Brand Impersonation Analysis (curated catalog + enabled user custom brands)
    const customBrands = await this.repository.getCustomBrands();
    const customCatalogEntries = toCustomBrandCatalogEntries(customBrands);
    const brandResult = await runSafely<ModuleExecutionResult<BrandImpersonationMetadata>>(
      () =>
        this.brandAnalyzer.analyze({
          hostname: urlResult.metadata.hostname,
          origin: parsedUrl.origin,
          pathname: parsedUrl.pathname,
          customBrands: customCatalogEntries,
        }),
      {
        moduleId: 'brand-impersonation',
        displayName: 'Brand Impersonation Analyzer',
        lifecycle: 'error',
        durationMs: 0,
        summary: 'Brand impersonation analyzer encountered an error; skipped safely.',
        metadata: {
          evaluated: false,
          classification: 'none',
          candidateBrand: null,
          matchedAlias: null,
          similarityScore: null,
          punycodeDecodedHostname: null,
          homoglyphDetected: false,
          note: 'Module execution failed safely.',
        },
        signals: [],
      },
    );

    // 4. Local allowlist/blocklist & Threat Intelligence Registry
    const threatStart = performance.now();
    const rawThreatResult = await runSafely<AggregatedThreatLookup>(
      () =>
        this.threatIntelRegistry.lookupAll({
          sanitizedUrl: urlResult.metadata.sanitizedUrl,
          hostname: urlResult.metadata.hostname,
        }),
      {
        results: [],
        signals: [],
        summary: 'Threat intelligence registry lookup failed safely.',
      },
    );
    const threatDuration = Math.max(0, Math.round(performance.now() - threatStart));

    const threatResultsFiltered = settings.localRulesEnabled
      ? rawThreatResult.results
      : rawThreatResult.results.map((item) =>
          item.providerId === 'local-user-rules'
            ? {
                ...item,
                status: 'unconfigured' as const,
                signals: [],
                note: 'Local allowlist/blocklist evaluation disabled in settings.',
              }
            : item,
        );

    const threatSignals = threatResultsFiltered.flatMap((item) => item.signals);
    const threatSummary = settings.localRulesEnabled
      ? rawThreatResult.summary
      : 'Local user rule matching disabled in settings; external feeds deferred.';

    // 5. Navigation Behavior Analysis
    const navBehavior = this.navigationBehavior.evaluateTab(request.tabId);

    // 6. Structural & Behavioral DOM Telemetry
    let pageSignals: PageSignals | null = request.pageSignals ?? null;
    let pageSignalsSummary = 'Structural page observation skipped or unavailable.';
    let pageSignalsLifecycle: ModuleExecutionSummary['lifecycle'] =
      settings.contentInspectionEnabled ? 'ready' : 'disabled';

    if (!settings.contentInspectionEnabled) {
      pageSignals = null;
      pageSignalsSummary = 'Content structural observation disabled in settings.';
    } else if (
      !pageSignals &&
      request.collectDomSignals &&
      typeof request.tabId === 'number' &&
      !this.isTabScanStale(request.tabId, scanToken)
    ) {
      pageSignals = await this.collectTabPageSignals(request.tabId);
    }

    if (pageSignals) {
      pageSignalsLifecycle = 'ready';
      pageSignalsSummary = `Observed ${pageSignals.formCount} form(s), ${pageSignals.iframeCount} iframe(s), ${pageSignals.totalLinkCount} link(s).`;
    }

    const baseSignals: DetectionSignal[] = [
      ...urlResult.signals,
      ...domainResult.signals,
      ...brandResult.signals,
      ...threatSignals,
      ...navBehavior.signals,
    ];

    const composedTelemetry: BehaviorTelemetry | undefined = pageSignals?.behavior
      ? {
          ...pageSignals.behavior,
          navigation: navBehavior.snapshot,
        }
      : typeof request.tabId === 'number'
        ? {
            forms: {
              totalForms: pageSignals?.formCount ?? 0,
              passwordFormCount: pageSignals?.hasPasswordInput ? 1 : 0,
              externalFormActionCount: pageSignals?.externalFormActionCount ?? 0,
              crossRegistrableDomainFormCount: 0,
              httpFormActionCount: 0,
              unusualFormActionCount: 0,
              dynamicallyInsertedFormCount: 0,
            },
            iframes: {
              totalIframes: pageSignals?.iframeCount ?? 0,
              sameDomainIframeCount: 0,
              thirdPartyIframeCount: 0,
              hiddenIframeCount: pageSignals?.hiddenIframeCount ?? 0,
              hiddenThirdPartyIframeCount: 0,
              suspiciousSchemeIframeCount: 0,
              dynamicallyInsertedIframeCount: 0,
            },
            resources: {
              externalScriptCount: 0,
              externalStylesheetCount: 0,
              externalIframeResourceCount: 0,
              mixedContentResourceCount: 0,
              uniqueExternalOrigins: [],
            },
            navigation: navBehavior.snapshot,
          }
        : undefined;

    // 7. Behavior Correlation Engine
    const correlationResult = this.behaviorCorrelation.evaluate({
      pageSignals,
      behaviorTelemetry: composedTelemetry ?? null,
      existingSignals: baseSignals,
      pageProtocol: urlResult.metadata.protocol,
      isLoopbackHost: domainResult.metadata.isLoopbackOrLocal,
    });

    if (composedTelemetry) {
      composedTelemetry.correlation = correlationResult.snapshot;
    }

    const moduleSummaries: ModuleExecutionSummary[] = [
      {
        moduleId: urlResult.moduleId,
        displayName: urlResult.displayName,
        lifecycle: urlResult.lifecycle,
        executedAt: evaluatedAt,
        durationMs: urlResult.durationMs,
        summary: urlResult.summary,
      },
      {
        moduleId: domainResult.moduleId,
        displayName: domainResult.displayName,
        lifecycle: domainResult.lifecycle,
        executedAt: evaluatedAt,
        durationMs: domainResult.durationMs,
        summary: domainResult.summary,
      },
      {
        moduleId: brandResult.moduleId,
        displayName: brandResult.displayName,
        lifecycle: brandResult.lifecycle,
        executedAt: evaluatedAt,
        durationMs: brandResult.durationMs,
        summary: brandResult.summary,
      },
      {
        moduleId: 'threat-intel',
        displayName: 'Threat Intelligence',
        lifecycle: settings.localRulesEnabled ? 'ready' : 'disabled',
        executedAt: evaluatedAt,
        durationMs: threatDuration,
        summary: threatSummary,
      },
      {
        moduleId: 'page-signals',
        displayName: 'Page Analyzer',
        lifecycle: pageSignalsLifecycle,
        executedAt: evaluatedAt,
        durationMs: 0,
        summary: pageSignals
          ? `${pageSignalsSummary} ${correlationResult.snapshot.summary}`
          : pageSignalsSummary,
      },
      {
        moduleId: 'risk-scoring',
        displayName: 'Risk Engine',
        lifecycle: 'ready',
        executedAt: evaluatedAt,
        durationMs: 0,
        summary: 'Aggregated deduplicated signals into normalized score and confidence.',
      },
    ];

    const signals: DetectionSignal[] = [
      ...baseSignals,
      ...correlationResult.signals,
    ];

    const userAllowlisted = threatSignals.some(
      (s) => s.id === 'local-allowlist-match',
    );
    const officialBrand =
      brandResult.metadata.classification === 'official_brand_domain'
        ? brandResult.metadata.candidateBrand
        : null;

    const storedUrl = settings.anonymizeLocalHistoryUrl
      ? parsedUrl.origin
      : urlResult.metadata.sanitizedUrl;

    const assessment = this.scorer.score({
      id: createAssessmentId(evaluatedAt, request.tabId),
      url: storedUrl,
      origin: parsedUrl.origin,
      hostname: urlResult.metadata.hostname,
      protocol: urlResult.metadata.protocol,
      tabId: request.tabId,
      evaluatedAt,
      signals,
      moduleSummaries,
      pageSignals,
      urlMetadata: {
        port: urlResult.metadata.port,
        pathname: settings.anonymizeLocalHistoryUrl ? '/' : urlResult.metadata.pathname,
        pathDepth: urlResult.metadata.pathDepth,
        queryParamCount: urlResult.metadata.queryParamCount,
        hasPunycodeLabel: urlResult.metadata.hasPunycodeLabel,
        queryParametersStripped: settings.stripQueryParams,
        urlLength: urlResult.metadata.urlLength,
        domainLength: urlResult.metadata.domainLength,
        shannonEntropy: urlResult.metadata.shannonEntropy,
        subdomainCount: urlResult.metadata.subdomainCount,
      },
      domainMetadata: {
        labels: domainResult.metadata.labels,
        labelCount: domainResult.metadata.labelCount,
        subdomainCount: domainResult.metadata.subdomainCount,
        tld: domainResult.metadata.tld,
        isIpLiteral: domainResult.metadata.isIpLiteral,
        tlsCertificateInspectionSupported:
          domainResult.metadata.tlsCertificateInspectionSupported,
        registrableDomain: domainResult.metadata.registrableDomain,
        publicSuffix: domainResult.metadata.publicSuffix,
        rdapStatus: domainResult.metadata.rdapStatus,
        domainAgeDays: domainResult.metadata.domainAgeDays,
        registrationDate: domainResult.metadata.registrationDate,
        dohStatus: domainResult.metadata.dohStatus,
        dohResolvedIpCount: domainResult.metadata.dohResolvedIpCount,
        dohHasMx: domainResult.metadata.dohHasMx,
      },
      threatIntelResults: threatResultsFiltered.map((item) => ({
        providerId: item.providerId,
        providerName: item.providerName,
        status: item.status,
        reputation: item.reputation,
        matchType: item.matchType,
        freshness: item.freshness,
        feedTimestamp: item.feedTimestamp,
        lookupTimestamp: item.lookupTimestamp,
        matchCount: item.signals.length,
        note: item.note,
      })),
      trustContext: {
        userAllowlisted,
        officialBrand,
      },
      limitations: [CHROME_TLS_LIMITATION_NOTE, PHASE_1_SCOPE_LIMITATION_NOTE],
    });

    if (composedTelemetry) {
      assessment.behaviorTelemetry = composedTelemetry;
    }

    // Stale assessment guard
    if (this.isTabScanStale(request.tabId, scanToken)) {
      const newer =
        typeof request.tabId === 'number'
          ? await this.repository.getTabAssessment(request.tabId)
          : null;
      return newer ?? assessment;
    }

    // 8. Active Protection (In-page Shadow DOM Warning & Deduplicated Browser Notifications)
    let warningBannerTriggered = false;
    let browserNotificationSent = false;

    if (request.recordInHistory !== false) {
      if (settings.highRiskAlertsEnabled && assessment.verdict === 'high') {
        const warningDismissed = await this.repository.isWarningDismissed(parsedUrl.origin);
        if (!warningDismissed && typeof request.tabId === 'number' && request.tabId >= 0) {
          warningBannerTriggered = await this.dispatchWarningBanner(
            request.tabId,
            assessment,
            Boolean(settings.strictSubmitGuardEnabled),
          );
        }
        if (!warningDismissed) {
          browserNotificationSent = await this.notificationService.notifyIfEligible(
            assessment,
            settings,
          );
        }
      }

      if (assessment.behaviorTelemetry) {
        assessment.behaviorTelemetry.protection = {
          warningBannerTriggered,
          browserNotificationSent,
          evaluatedAt,
        };
      }

      await this.repository.recordAssessment(assessment);
      await this.updateActionBadge(request.tabId, assessment, settings.showBadgeVerdict);
    }

    return assessment;
  }

  async preScanUrl(rawUrl: string): Promise<ExplainableAssessment> {
    return this.scanUrl({
      rawUrl,
      collectDomSignals: false,
      recordInHistory: false,
    });
  }

  async checkOutboundLink(
    rawUrl: string,
    currentOrigin?: string,
  ): Promise<{
    enabled: boolean;
    shouldWarn: boolean;
    verdict: ExplainableAssessment['verdict'];
    score: number | null;
    reason?: string;
  }> {
    const settings = await this.repository.getSettings();
    const enabled = settings.outboundLinkGuardEnabled !== false;
    if (!enabled) {
      return {
        enabled: false,
        shouldWarn: false,
        verdict: 'not_evaluated',
        score: null,
      };
    }

    const parsed = parseUrlSafely(rawUrl);
    if (!parsed || !isInspectableUrl(rawUrl)) {
      return {
        enabled: true,
        shouldWarn: false,
        verdict: 'not_evaluated',
        score: null,
      };
    }

    if (currentOrigin && parsed.origin.toLowerCase() === currentOrigin.toLowerCase()) {
      return {
        enabled: true,
        shouldWarn: false,
        verdict: 'low',
        score: 0,
      };
    }

    const assessment = await this.scanUrl({
      rawUrl,
      collectDomSignals: false,
      recordInHistory: false,
      skipNetworkEnrichment: true,
    });

    const isBlocklistOrIntelHit = assessment.signals.some(
      (s) => s.category === 'threat-intel' && s.severity !== 'info',
    );
    const shouldWarn =
      isBlocklistOrIntelHit ||
      assessment.verdict === 'high' ||
      assessment.verdict === 'elevated' ||
      (assessment.score !== null && assessment.score >= 45);

    const reason =
      assessment.contributions[0]?.title ?? assessment.signals[0]?.title ?? assessment.summary;

    return {
      enabled: true,
      shouldWarn,
      verdict: assessment.verdict,
      score: assessment.score,
      reason: shouldWarn ? reason : undefined,
    };
  }

  private async dispatchWarningBanner(
    tabId: number,
    assessment: ExplainableAssessment,
    strictSubmitActive = false,
  ): Promise<boolean> {
    if (typeof chrome === 'undefined' || !chrome.tabs?.sendMessage) {
      return false;
    }
    try {
      const primaryReason =
        assessment.contributions[0]?.title ?? assessment.summary;
      const response = (await chrome.tabs.sendMessage(tabId, {
        type: 'SHOW_RISK_WARNING',
        payload: {
          assessmentId: assessment.id,
          hostname: assessment.hostname || assessment.origin,
          verdict: assessment.verdict,
          score: assessment.score,
          reason: primaryReason,
          strictSubmitActive,
        },
      })) as { ok?: boolean; displayed?: boolean } | undefined;
      return Boolean(response?.ok && response.displayed);
    } catch {
      return false;
    }
  }

  private async updateActionBadge(
    tabId: number | undefined,
    assessment: ExplainableAssessment,
    enabled: boolean,
  ): Promise<void> {
    if (
      typeof tabId !== 'number' ||
      tabId < 0 ||
      typeof chrome === 'undefined' ||
      !chrome.action?.setBadgeText
    ) {
      return;
    }

    try {
      if (!enabled || assessment.verdict === 'not_evaluated') {
        await chrome.action.setBadgeText({ tabId, text: '' });
        return;
      }
      if (assessment.verdict === 'high') {
        await chrome.action.setBadgeText({ tabId, text: '!' });
        await chrome.action.setBadgeBackgroundColor({ tabId, color: '#e11d48' });
      } else if (assessment.verdict === 'elevated' || assessment.verdict === 'moderate') {
        await chrome.action.setBadgeText({ tabId, text: '?' });
        await chrome.action.setBadgeBackgroundColor({ tabId, color: '#d97706' });
      } else {
        await chrome.action.setBadgeText({ tabId, text: 'OK' });
        await chrome.action.setBadgeBackgroundColor({ tabId, color: '#059669' });
      }
    } catch {
      // Ignore if tab closed before badge update completed
    }
  }

  async collectTabPageSignals(tabId: number): Promise<PageSignals | null> {
    if (typeof chrome === 'undefined' || !chrome.tabs?.sendMessage) {
      return null;
    }
    try {
      const response = (await chrome.tabs.sendMessage(tabId, {
        type: 'COLLECT_PAGE_SIGNALS',
      })) as { ok?: boolean; signals?: PageSignals } | undefined;
      return response?.ok && response.signals ? response.signals : null;
    } catch {
      return null;
    }
  }
}

async function runSafely<T>(fn: () => Promise<T>, fallback: T): Promise<T> {
  try {
    return await fn();
  } catch {
    return fallback;
  }
}

function createAssessmentId(timestamp: number, tabId?: number): string {
  const randomSuffix = Math.random().toString(36).slice(2, 8);
  return `pg-${timestamp}-${tabId ?? 'na'}-${randomSuffix}`;
}
