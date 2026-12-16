import type { ExplainableAssessment, ExtensionSettings } from '@/shared/types';
import { sanitizeUrlForPrivacy } from '@/shared/urlUtils';

export interface VerifiedCheckItem {
  id: string;
  label: string;
  detail: string;
}

/**
 * Computes transparent, verifiable passed-check items strictly from actual
 * telemetry and signal execution results on the given assessment.
 */
export function getVerifiedChecks(assessment: ExplainableAssessment): VerifiedCheckItem[] {
  const signalIds = new Set(assessment.signals.map((s) => s.id));
  const readyModules = new Set(
    assessment.moduleSummaries
      .filter((m) => m.lifecycle === 'ready')
      .map((m) => m.moduleId),
  );
  const checks: VerifiedCheckItem[] = [];

  if (assessment.officialBrandName) {
    checks.push({
      id: 'verified-official-brand',
      label: `Official ${assessment.officialBrandName} Domain`,
      detail: 'Hostname matches recognized official brand domains.',
    });
  }

  if (assessment.userAllowlisted || signalIds.has('local-allowlist-match')) {
    checks.push({
      id: 'verified-user-allowlist',
      label: 'Trusted by User Allowlist',
      detail: 'Explicitly trusted in your local allowlist rules.',
    });
  }

  if (assessment.protocol === 'https') {
    checks.push({
      id: 'verified-https-scheme',
      label: 'HTTPS Transport Scheme',
      detail: 'Page served over encrypted https:// transport.',
    });
  }

  if (
    readyModules.has('url-analysis') &&
    !signalIds.has('url-punycode-idn') &&
    !signalIds.has('brand-homoglyph-impersonation')
  ) {
    checks.push({
      id: 'verified-no-homoglyph',
      label: 'No Punycode / Homoglyph Spoofing',
      detail: 'Hostname uses standard characters without IDN deception.',
    });
  }

  if (
    readyModules.has('brand-impersonation') &&
    !assessment.signals.some((s) => s.category === 'brand' && s.severity !== 'info')
  ) {
    checks.push({
      id: 'verified-no-brand-spoof',
      label: 'No Brand Impersonation Match',
      detail: 'Domain does not imitate protected or custom brands.',
    });
  }

  if (
    assessment.pageSignals &&
    !signalIds.has('behavior-password-external-form') &&
    !signalIds.has('behavior-password-http-form')
  ) {
    checks.push({
      id: 'verified-no-password-exfil',
      label: 'No External Password Exfiltration',
      detail: 'Observed forms do not submit passwords cross-domain or over HTTP.',
    });
  }

  const localRuleResult = assessment.threatIntelResults?.find(
    (item) => item.providerId === 'local-user-rules',
  );
  if (localRuleResult && localRuleResult.status === 'no_match') {
    checks.push({
      id: 'verified-local-blocklist-clear',
      label: 'Clear of Local Blocklist',
      detail: 'Domain did not match any blocked rules locally.',
    });
  }

  const externalCleanProviders = (assessment.threatIntelResults ?? []).filter(
    (item) =>
      item.providerId !== 'local-user-rules' &&
      item.reputation === 'not_listed' &&
      item.status === 'no_match',
  );
  if (externalCleanProviders.length > 0) {
    checks.push({
      id: 'verified-external-feeds-clean',
      label: `Unlisted in ${externalCleanProviders.map((p) => p.providerName).join(', ')}`,
      detail: 'Checked against active cached external threat feeds with zero matches.',
    });
  }

  return checks;
}

/**
 * Produces a privacy-sanitized single-website security report suitable for sharing
 * or archiving, omitting tab IDs, secrets, and query parameters when configured.
 */
export function serializeSingleAssessmentReport(
  assessment: ExplainableAssessment,
  settings: ExtensionSettings,
): string {
  const sanitizedUrl = settings.anonymizeLocalHistoryUrl
    ? assessment.origin
    : sanitizeUrlForPrivacy(assessment.url, settings.stripQueryParams);

  const report = {
    schemaVersion: 1,
    reportType: 'phishguard-site-analysis',
    exportedAt: new Date().toISOString(),
    website: {
      url: sanitizedUrl,
      origin: assessment.origin,
      hostname: assessment.hostname,
      protocol: assessment.protocol,
      officialBrandName: assessment.officialBrandName ?? null,
    },
    evaluation: {
      id: assessment.id,
      evaluatedAt: new Date(assessment.evaluatedAt).toISOString(),
      assessmentState: assessment.assessmentState,
      verdict: assessment.verdict,
      score: assessment.score,
      confidence: assessment.confidence ?? null,
      summary: assessment.summary,
    },
    verifiedChecks: getVerifiedChecks(assessment),
    signals: assessment.signals,
    contributions: assessment.contributions,
    urlMetadata: assessment.urlMetadata ?? null,
    domainMetadata: assessment.domainMetadata ?? null,
    threatIntelResults: assessment.threatIntelResults ?? [],
    limitations: assessment.limitations,
  };

  return JSON.stringify(report, null, 2);
}
