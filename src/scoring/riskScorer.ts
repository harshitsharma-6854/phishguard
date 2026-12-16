import type {
  DetectionSignal,
  ExplainableAssessment,
  RiskFactorContribution,
} from '@/shared/types';
import {
  DEFAULT_SCORING_CONFIG,
  mapScoreToVerdict,
  type ScoringConfig,
  type ScoringInput,
  type VerdictThresholds,
} from './types';

function deduplicateSignals(
  signals: DetectionSignal[],
  categoryWeights: ScoringConfig['categoryWeights'],
): DetectionSignal[] {
  const strongestByKey = new Map<string, DetectionSignal>();

  for (const signal of signals) {
    const key = signal.dedupeKey ?? signal.id;
    const existing = strongestByKey.get(key);
    const currentEffective =
      signal.scoreImpact * signal.weight * (categoryWeights[signal.category] ?? 1);

    if (!existing) {
      strongestByKey.set(key, signal);
      continue;
    }

    const existingEffective =
      existing.scoreImpact *
      existing.weight *
      (categoryWeights[existing.category] ?? 1);

    if (currentEffective > existingEffective) {
      strongestByKey.set(key, signal);
    }
  }

  return Array.from(strongestByKey.values());
}

const TRUSTED_CONTEXT_NOISE_SIGNAL_IDS = new Set([
  'url-elevated-length',
  'url-excessive-length',
  'url-high-entropy',
  'url-encoding-obfuscation',
  'url-external-redirect-param',
  'url-double-slash-path',
  'behavior-hidden-external-iframe',
  'behavior-cross-domain-form',
  'behavior-http-form',
]);

const CRITICAL_THREAT_SIGNAL_IDS = new Set([
  'local-blocklist-match',
  'url-embedded-credentials',
  'url-ip-address-host',
  'url-unusual-port',
  'behavior-password-external-form',
  'behavior-password-http-form',
  'behavior-unusual-form-action',
  'behavior-suspicious-iframe-scheme',
  'behavior-mixed-active-content',
  'behavior-correlated-credential-harvest',
  'behavior-correlated-hidden-iframe-auth',
  'behavior-correlated-dynamic-phish',
]);

function hasCoreLocalInspection(input: ScoringInput): boolean {
  const readyModules = new Set(
    input.moduleSummaries
      .filter((mod) => mod.lifecycle === 'ready')
      .map((mod) => mod.moduleId),
  );
  return (
    readyModules.has('url-analysis') &&
    readyModules.has('domain-intelligence') &&
    readyModules.has('brand-impersonation') &&
    readyModules.has('threat-intel')
  );
}

function hasActiveExternalCleanCheck(input: ScoringInput): boolean {
  return (input.threatIntelResults ?? []).some(
    (item) =>
      item.providerId !== 'local-user-rules' &&
      item.reputation === 'not_listed' &&
      item.status === 'no_match',
  );
}

/**
 * Aggregates deduplicated module signals into a transparent, explainable assessment.
 * Separates risk score (0..100) from evidence confidence (0..100), and avoids
 * claiming full safety on partial checks without DOM or threat-intel coverage.
 */
export class ExplainableRiskScorer {
  private readonly config: ScoringConfig;

  constructor(
    thresholdsOrConfig: VerdictThresholds | Partial<ScoringConfig> = DEFAULT_SCORING_CONFIG,
  ) {
    if ('moderateMin' in thresholdsOrConfig) {
      this.config = {
        ...DEFAULT_SCORING_CONFIG,
        thresholds: thresholdsOrConfig,
      };
    } else {
      this.config = {
        ...DEFAULT_SCORING_CONFIG,
        ...thresholdsOrConfig,
        thresholds: thresholdsOrConfig.thresholds ?? DEFAULT_SCORING_CONFIG.thresholds,
        categoryWeights: {
          ...DEFAULT_SCORING_CONFIG.categoryWeights,
          ...thresholdsOrConfig.categoryWeights,
        },
      };
    }
  }

  score(input: ScoringInput): ExplainableAssessment {
    const userAllowlisted = Boolean(input.trustContext?.userAllowlisted);
    const officialBrand = input.trustContext?.officialBrand ?? null;

    const rawRiskSignals = input.signals.filter(
      (signal) => signal.scoreImpact > 0 || signal.severity !== 'info',
    );

    const hasCriticalThreat = rawRiskSignals.some(
      (signal) =>
        CRITICAL_THREAT_SIGNAL_IDS.has(signal.id) ||
        (signal.category === 'threat-intel' && signal.severity !== 'info'),
    );

    const riskBearingSignals =
      (userAllowlisted || officialBrand) && !hasCriticalThreat
        ? rawRiskSignals.filter(
            (signal) => !TRUSTED_CONTEXT_NOISE_SIGNAL_IDS.has(signal.id),
          )
        : rawRiskSignals;

    const dedupedSignals = deduplicateSignals(
      riskBearingSignals,
      this.config.categoryWeights,
    );

    if (dedupedSignals.length === 0) {
      if (userAllowlisted || officialBrand) {
        const trustLabel = userAllowlisted
          ? 'user allowlist'
          : `recognized ${officialBrand} official domain`;
        return {
          id: input.id,
          url: input.url,
          origin: input.origin,
          hostname: input.hostname,
          protocol: input.protocol,
          tabId: input.tabId,
          evaluatedAt: input.evaluatedAt,
          assessmentState: 'evaluated',
          verdict: 'low',
          score: 0,
          confidence: userAllowlisted ? 90 : 85,
          summary: `Verified via ${trustLabel} with zero suspicious indicators detected locally.`,
          signals: input.signals,
          contributions: [],
          moduleSummaries: input.moduleSummaries,
          pageSignals: input.pageSignals,
          urlMetadata: input.urlMetadata,
          domainMetadata: input.domainMetadata,
          threatIntelResults: input.threatIntelResults,
          officialBrandName: officialBrand,
          userAllowlisted,
          limitations: input.limitations,
        };
      }

      const activeExternalClean = hasActiveExternalCleanCheck(input);
      const coreLocalClean = hasCoreLocalInspection(input);

      if (activeExternalClean || coreLocalClean) {
        const hasDom = Boolean(input.pageSignals);
        const confidence = activeExternalClean
          ? hasDom
            ? 80
            : 72
          : hasDom
            ? 70
            : 55;
        const summary = activeExternalClean
          ? 'Low risk (0/100): Local inspection and active external threat intelligence found no suspicious indicators.'
          : hasDom
            ? 'Low local risk (0/100): URL, domain, brand, and DOM inspection found no suspicious indicators (external threat feeds offline).'
            : 'Low URL/domain/brand risk (0/100): No suspicious indicators found locally (DOM telemetry not attached; external threat feeds offline).';

        return {
          id: input.id,
          url: input.url,
          origin: input.origin,
          hostname: input.hostname,
          protocol: input.protocol,
          tabId: input.tabId,
          evaluatedAt: input.evaluatedAt,
          assessmentState: 'evaluated',
          verdict: 'low',
          score: 0,
          confidence,
          summary,
          signals: input.signals,
          contributions: [],
          moduleSummaries: input.moduleSummaries,
          pageSignals: input.pageSignals,
          urlMetadata: input.urlMetadata,
          domainMetadata: input.domainMetadata,
          threatIntelResults: input.threatIntelResults,
          officialBrandName: officialBrand,
          userAllowlisted,
          limitations: input.limitations,
        };
      }

      return {
        id: input.id,
        url: input.url,
        origin: input.origin,
        hostname: input.hostname,
        protocol: input.protocol,
        tabId: input.tabId,
        evaluatedAt: input.evaluatedAt,
        assessmentState: 'not_evaluated',
        verdict: 'not_evaluated',
        score: null,
        confidence: null,
        summary:
          'Partial URL check completed with no risk findings; reload tab for DOM telemetry or enable external threat feeds for full verification.',
        signals: input.signals,
        contributions: [],
        moduleSummaries: input.moduleSummaries,
        pageSignals: input.pageSignals,
        urlMetadata: input.urlMetadata,
        domainMetadata: input.domainMetadata,
        threatIntelResults: input.threatIntelResults,
        officialBrandName: officialBrand,
        userAllowlisted,
        limitations: input.limitations,
      };
    }

    const contributions: RiskFactorContribution[] = dedupedSignals
      .map((signal) => {
        const categoryMultiplier =
          this.config.categoryWeights[signal.category] ?? 1;
        const clampedWeight = Math.min(
          1,
          Math.max(0, signal.weight * categoryMultiplier),
        );
        const clampedImpact = Math.min(100, Math.max(0, signal.scoreImpact));
        const weightedContribution = Number(
          (clampedImpact * clampedWeight).toFixed(2),
        );
        return {
          signalId: signal.id,
          moduleId: signal.moduleId,
          title: signal.title,
          weight: clampedWeight,
          rawImpact: clampedImpact,
          weightedContribution,
          explanation: signal.explanation,
        };
      })
      .sort((a, b) => b.weightedContribution - a.weightedContribution);

    const totalWeight = contributions.reduce((acc, item) => acc + item.weight, 0);
    const totalWeightedImpact = contributions.reduce(
      (acc, item) => acc + item.weightedContribution,
      0,
    );

    const baseScore =
      totalWeight > 0 ? totalWeightedImpact / Math.max(1, totalWeight) : 0;

    const independentModules = new Set(dedupedSignals.map((s) => s.moduleId));
    const corroborationBoost =
      independentModules.size > 1
        ? Math.min(
            this.config.maxCorroborationBonus,
            (independentModules.size - 1) * this.config.corroborationBonusPerModule,
          )
        : 0;

    const rawScore = Math.round(
      Math.min(100, Math.max(0, baseScore + corroborationBoost)),
    );

    const avgSignalConfidence =
      dedupedSignals.reduce(
        (acc, sig) => acc + (sig.confidence ?? Math.round(sig.weight * 80)),
        0,
      ) / dedupedSignals.length;
    const confidence = Math.round(
      Math.min(
        100,
        Math.max(
          25,
          avgSignalConfidence + (independentModules.size - 1) * 10,
        ),
      ),
    );

    const verdict = mapScoreToVerdict(rawScore, this.config.thresholds);
    const topFactor = contributions[0];
    const summary = topFactor
      ? `Evaluated ${contributions.length} independent risk factor(s) across ${independentModules.size} module(s); primary driver: ${topFactor.title}.`
      : `Evaluated ${contributions.length} risk factor(s).`;

    return {
      id: input.id,
      url: input.url,
      origin: input.origin,
      hostname: input.hostname,
      protocol: input.protocol,
      tabId: input.tabId,
      evaluatedAt: input.evaluatedAt,
      assessmentState: 'evaluated',
      verdict,
      score: rawScore,
      confidence,
      summary,
      signals: dedupedSignals,
      contributions,
      moduleSummaries: input.moduleSummaries,
      pageSignals: input.pageSignals,
      urlMetadata: input.urlMetadata,
      domainMetadata: input.domainMetadata,
      threatIntelResults: input.threatIntelResults,
      officialBrandName: officialBrand,
      userAllowlisted,
      limitations: input.limitations,
    };
  }
}
