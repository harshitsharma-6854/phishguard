import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Database,
  Download,
  FileCode2,
  Globe,
  Info,
  Layers,
  Link2,
  Lock,
  Navigation,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
} from 'lucide-react';
import { getVerifiedChecks } from '@/scoring/verifiedChecks';
import { t } from '@/shared/i18n';
import type { ExplainableAssessment } from '@/shared/types';
import { Badge } from './Badge';
import { RiskGauge } from './RiskGauge';
import {
  formatTimestamp,
  getLifecycleBadge,
  getSeverityBadge,
  getVerdictMeta,
} from './verdictMeta';

interface WebsiteAnalysisViewProps {
  assessment: ExplainableAssessment;
  compact?: boolean;
  onQuickRule?: (list: 'allowlist' | 'blocklist', domain: string) => void;
  onQuickProtectBrand?: (domain: string) => void;
  onRescan?: (url: string) => void;
  onExportReport?: (assessment: ExplainableAssessment) => void;
}

export function WebsiteAnalysisView({
  assessment,
  compact = false,
  onQuickRule,
  onQuickProtectBrand,
  onRescan,
  onExportReport,
}: WebsiteAnalysisViewProps) {
  const verdictMeta = getVerdictMeta(assessment.verdict);
  const verifiedChecks = compact ? [] : getVerifiedChecks(assessment);

  return (
    <div className="space-y-3">
      {/* Verdict & Risk Gauge Summary */}
      <div className="rounded-md border border-outline-variant bg-surface-container-low p-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="min-w-0 flex-1 space-y-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge tone={verdictMeta.tone}>
                {assessment.verdict === 'not_evaluated' ? (
                  <ShieldQuestion aria-hidden="true" className="h-3 w-3" />
                ) : assessment.verdict === 'high' ? (
                  <ShieldAlert aria-hidden="true" className="h-3 w-3" />
                ) : assessment.verdict === 'low' ? (
                  <CheckCircle2 aria-hidden="true" className="h-3 w-3" />
                ) : (
                  <AlertTriangle aria-hidden="true" className="h-3 w-3" />
                )}
                {verdictMeta.label}
              </Badge>

              <Badge tone={assessment.protocol === 'https' ? 'success' : 'warning'}>
                <Lock aria-hidden="true" className="h-3 w-3" />
                {assessment.protocol.toUpperCase()} Scheme
              </Badge>

              {assessment.officialBrandName && (
                <Badge tone="success">
                  <ShieldCheck aria-hidden="true" className="h-3 w-3" />
                  Official {assessment.officialBrandName}
                </Badge>
              )}

              {assessment.importedHistorical && (
                <Badge tone="neutral">Imported Historical Record</Badge>
              )}
            </div>

            <div>
              <p className="truncate font-mono text-sm font-semibold text-on-surface">
                {assessment.hostname || assessment.origin}
              </p>
              <p className="mt-0.5 truncate font-mono text-[11px] text-outline">
                {assessment.url}
              </p>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-mono text-[10px] text-outline">
                <Clock aria-hidden="true" className="h-3 w-3" />
                <span>SCANNED {formatTimestamp(assessment.evaluatedAt)}</span>
              </div>
              {!compact &&
                (onQuickRule || onQuickProtectBrand || onRescan || onExportReport) && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    {onRescan && (
                      <button
                        type="button"
                        onClick={() => onRescan(assessment.url)}
                        className="inline-flex items-center gap-1 rounded-sm border border-outline-variant bg-surface-container-high px-2 py-0.5 font-mono text-[10px] font-semibold text-on-surface hover:border-primary/50 hover:text-primary"
                      >
                        <RefreshCw aria-hidden="true" className="h-2.5 w-2.5" />
                        Re-Scan
                      </button>
                    )}
                    {onExportReport && (
                      <button
                        type="button"
                        onClick={() => onExportReport(assessment)}
                        className="inline-flex items-center gap-1 rounded-sm border border-outline-variant bg-surface-container-high px-2 py-0.5 font-mono text-[10px] font-semibold text-on-surface hover:border-primary/50 hover:text-primary"
                      >
                        <Download aria-hidden="true" className="h-2.5 w-2.5" />
                        Export JSON
                      </button>
                    )}
                    {assessment.hostname && onQuickRule && (
                      <>
                        <button
                          type="button"
                          onClick={() => onQuickRule('allowlist', assessment.hostname)}
                          className="rounded-sm border border-primary/40 bg-primary/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-primary hover:bg-primary/20"
                        >
                          {t('quickTrustSite')}
                        </button>
                        <button
                          type="button"
                          onClick={() => onQuickRule('blocklist', assessment.hostname)}
                          className="rounded-sm border border-error/40 bg-error/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-error hover:bg-error/20"
                        >
                          {t('quickBlockSite')}
                        </button>
                      </>
                    )}
                    {assessment.hostname && onQuickProtectBrand && (
                      <button
                        type="button"
                        onClick={() => onQuickProtectBrand(assessment.hostname)}
                        className="rounded-sm border border-secondary/40 bg-secondary/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-secondary hover:bg-secondary/20"
                      >
                        {t('quickProtectBrand')}
                      </button>
                    )}
                  </div>
                )}
            </div>
          </div>

          <div className="shrink-0 rounded-sm border border-outline-variant bg-surface-container-lowest px-3.5 py-2.5">
            <RiskGauge
              score={assessment.score}
              verdict={assessment.verdict}
              confidence={assessment.confidence ?? null}
              compact={compact}
            />
          </div>
        </div>

        <p className="mt-3 border-t border-outline-variant/80 pt-2.5 text-xs leading-relaxed text-on-surface-variant">
          {assessment.summary}
        </p>
      </div>

      {/* Detection Evidence & Risk Breakdown */}
      <div className="rounded-md border border-outline-variant bg-surface-container-low p-4">
        <div className="mb-3 flex items-center justify-between gap-2 border-b border-outline-variant/80 pb-2">
          <h3 className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface">
            <Activity aria-hidden="true" className="h-3.5 w-3.5 text-primary" />
            <span>
              {compact ? 'Security Findings Preview' : 'Detection Evidence & Risk Breakdown'}
            </span>
          </h3>
          <span className="font-mono text-[11px] tabular-nums text-outline">
            {assessment.signals.length} signal(s)
          </span>
        </div>

        {assessment.signals.length === 0 ? (
          <div className="rounded-sm border border-dashed border-outline-variant bg-surface-container-lowest px-3 py-2.5 text-xs text-on-surface-variant">
            No risk detection findings emitted for this scan.
          </div>
        ) : (
          <ul className="divide-y divide-outline-variant border border-outline-variant bg-surface-container-lowest">
            {(compact ? assessment.signals.slice(0, 3) : assessment.signals).map(
              (signal) => {
                const sev = getSeverityBadge(signal.severity);
                const contribution = assessment.contributions.find(
                  (c) => c.signalId === signal.id,
                );
                const isExternalIntel =
                  signal.moduleId === 'threat-intel' &&
                  signal.id !== 'local-blocklist-match' &&
                  signal.id !== 'local-allowlist-match';
                return (
                  <li key={signal.id} className="p-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone={sev.tone}>{sev.label}</Badge>
                        <Badge tone={isExternalIntel ? 'warning' : 'info'}>
                          {isExternalIntel ? 'External Threat Intel' : 'Local Analysis'}
                        </Badge>
                        <span className="font-semibold text-on-surface">{signal.title}</span>
                      </div>
                      {contribution && (
                        <span className="font-mono text-[11px] tabular-nums text-warning">
                          +{contribution.weightedContribution} weighted
                        </span>
                      )}
                    </div>
                    <p className="mt-1.5 text-on-surface-variant">{signal.explanation}</p>
                    {!compact && signal.evidence && (
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {Object.entries(signal.evidence).map(([k, v]) => (
                          <span
                            key={k}
                            className="rounded-sm border border-outline-variant bg-surface-container-low px-1.5 py-0.5 font-mono text-[10px] text-on-surface-variant"
                          >
                            {k}={String(v)}
                          </span>
                        ))}
                      </div>
                    )}
                  </li>
                );
              },
            )}
          </ul>
        )}
      </div>

      {/* Verified Passed Security Checks */}
      {!compact && verifiedChecks.length > 0 && (
        <div className="rounded-md border border-outline-variant bg-surface-container-low p-4">
          <div className="mb-2.5 flex items-center justify-between gap-2 border-b border-outline-variant/80 pb-2">
            <h3 className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface">
              <ShieldCheck aria-hidden="true" className="h-3.5 w-3.5 text-primary" />
              <span>Verified Security Checks Passed</span>
            </h3>
            <span className="font-mono text-[11px] tabular-nums text-primary">
              {verifiedChecks.length} passed
            </span>
          </div>
          <ul className="grid gap-2 sm:grid-cols-2">
            {verifiedChecks.map((check) => (
              <li
                key={check.id}
                className="flex items-start gap-2 rounded-sm border border-primary/25 bg-surface-container-lowest p-2.5 text-xs"
              >
                <CheckCircle2
                  aria-hidden="true"
                  className="mt-0.5 h-3.5 w-3.5 shrink-0 text-primary"
                />
                <div>
                  <p className="font-semibold text-on-surface">{check.label}</p>
                  <p className="mt-0.5 text-[11px] text-on-surface-variant">{check.detail}</p>
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* URL Characteristics & Domain Information */}
      {!compact && (assessment.urlMetadata || assessment.domainMetadata) && (
        <div className="grid gap-3 md:grid-cols-2">
          {assessment.urlMetadata && (
            <div className="rounded-md border border-outline-variant bg-surface-container-low p-4">
              <h3 className="mb-2.5 flex items-center gap-1.5 border-b border-outline-variant/80 pb-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface">
                <Link2 aria-hidden="true" className="h-3.5 w-3.5 text-primary" />
                <span>URL Characteristics</span>
              </h3>
              <dl className="grid grid-cols-2 gap-2 text-xs">
                <TelemetryDatum label="Scheme" value={assessment.protocol.toUpperCase()} />
                <TelemetryDatum label="Port" value={assessment.urlMetadata.port || 'Default'} />
                <TelemetryDatum
                  label="Path Depth"
                  value={String(assessment.urlMetadata.pathDepth)}
                />
                <TelemetryDatum
                  label="Query Params"
                  value={String(assessment.urlMetadata.queryParamCount)}
                />
                <TelemetryDatum
                  label="Punycode Label"
                  value={assessment.urlMetadata.hasPunycodeLabel ? 'Detected (xn--)' : 'None'}
                />
                <TelemetryDatum
                  label="Privacy Stripping"
                  value={assessment.urlMetadata.queryParametersStripped ? 'Active' : 'Off'}
                />
              </dl>
            </div>
          )}

          {assessment.domainMetadata && (
            <div className="rounded-md border border-outline-variant bg-surface-container-low p-4">
              <h3 className="mb-2.5 flex items-center gap-1.5 border-b border-outline-variant/80 pb-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface">
                <Globe aria-hidden="true" className="h-3.5 w-3.5 text-primary" />
                <span>Domain Information</span>
              </h3>
              <dl className="grid grid-cols-2 gap-2 text-xs">
                <TelemetryDatum
                  label="Registrable Domain"
                  value={assessment.domainMetadata.registrableDomain || assessment.hostname}
                />
                <TelemetryDatum
                  label="Public Suffix"
                  value={
                    assessment.domainMetadata.publicSuffix
                      ? `.${assessment.domainMetadata.publicSuffix}`
                      : assessment.domainMetadata.tld
                        ? `.${assessment.domainMetadata.tld}`
                        : 'N/A'
                  }
                />
                <TelemetryDatum
                  label="Subdomain Depth"
                  value={String(assessment.domainMetadata.subdomainCount)}
                />
                <TelemetryDatum
                  label="IP Literal Host"
                  value={assessment.domainMetadata.isIpLiteral ? 'Yes' : 'No'}
                />
                <TelemetryDatum label="X.509 Cert Inspection" value="Unavailable in MV3" />
                <TelemetryDatum
                  label="RDAP Domain Age"
                  value={
                    assessment.domainMetadata.rdapStatus === 'ok' &&
                    assessment.domainMetadata.domainAgeDays !== null &&
                    assessment.domainMetadata.domainAgeDays !== undefined
                      ? `${assessment.domainMetadata.domainAgeDays} day(s)`
                      : assessment.domainMetadata.rdapStatus === 'disabled'
                        ? 'Disabled (Opt-in)'
                        : assessment.domainMetadata.rdapStatus ?? 'Unknown'
                  }
                />
                <TelemetryDatum
                  label="DoH DNS Resolution"
                  value={
                    assessment.domainMetadata.dohStatus === 'ok'
                      ? `${assessment.domainMetadata.dohResolvedIpCount ?? 0} IP(s) · MX ${
                          assessment.domainMetadata.dohHasMx ? 'Yes' : 'No'
                        }`
                      : assessment.domainMetadata.dohStatus === 'disabled' ||
                          !assessment.domainMetadata.dohStatus
                        ? 'Disabled (Opt-in)'
                        : assessment.domainMetadata.dohStatus
                  }
                />
              </dl>
            </div>
          )}
        </div>
      )}

      {/* Page Structure Findings */}
      {assessment.pageSignals && (
        <div className="rounded-md border border-outline-variant bg-surface-container-low p-4">
          <div className="mb-2.5 flex items-center justify-between gap-2 border-b border-outline-variant/80 pb-2">
            <h3 className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface">
              <FileCode2 aria-hidden="true" className="h-3.5 w-3.5 text-primary" />
              <span>Page Structure Findings</span>
            </h3>
            <span className="font-mono text-[10px] uppercase tracking-wider text-outline">
              Structural DOM only
            </span>
          </div>
          <div className="grid grid-cols-3 divide-x divide-outline-variant border border-outline-variant bg-surface-container-lowest text-center text-xs">
            <div className="p-2.5">
              <p className="font-mono text-[10px] uppercase tracking-wider text-outline">Forms</p>
              <p className="mt-0.5 font-mono text-sm font-bold tabular-nums text-on-surface">
                {assessment.pageSignals.formCount}
              </p>
            </div>
            <div className="p-2.5">
              <p className="font-mono text-[10px] uppercase tracking-wider text-outline">
                Password Field
              </p>
              <p className="mt-0.5 font-mono text-sm font-bold text-on-surface">
                {assessment.pageSignals.hasPasswordInput ? 'Present' : 'None'}
              </p>
            </div>
            <div className="p-2.5">
              <p className="font-mono text-[10px] uppercase tracking-wider text-outline">Iframes</p>
              <p className="mt-0.5 font-mono text-sm font-bold tabular-nums text-on-surface">
                {assessment.pageSignals.iframeCount}
              </p>
            </div>
          </div>
          {!compact && (
            <div className="mt-2 grid grid-cols-3 divide-x divide-outline-variant border border-outline-variant bg-surface-container-lowest text-center text-xs">
              <div className="p-2">
                <p className="font-mono text-[10px] uppercase tracking-wider text-outline">
                  External Form Actions
                </p>
                <p className="mt-0.5 font-mono text-xs font-semibold tabular-nums text-on-surface">
                  {assessment.pageSignals.externalFormActionCount}
                </p>
              </div>
              <div className="p-2">
                <p className="font-mono text-[10px] uppercase tracking-wider text-outline">
                  Hidden Iframes
                </p>
                <p className="mt-0.5 font-mono text-xs font-semibold tabular-nums text-on-surface">
                  {assessment.pageSignals.hiddenIframeCount}
                </p>
              </div>
              <div className="p-2">
                <p className="font-mono text-[10px] uppercase tracking-wider text-outline">
                  External / Total Links
                </p>
                <p className="mt-0.5 font-mono text-xs font-semibold tabular-nums text-on-surface">
                  {assessment.pageSignals.externalLinkCount} /{' '}
                  {assessment.pageSignals.totalLinkCount}
                </p>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Behavioral Analysis, Resources, Navigation & Active Protection */}
      {!compact && assessment.behaviorTelemetry && (
        <div className="space-y-3">
          <div className="grid gap-3 md:grid-cols-2">
            <div className="rounded-md border border-outline-variant bg-surface-container-low p-4">
              <h3 className="mb-2.5 flex items-center gap-1.5 border-b border-outline-variant/80 pb-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface">
                <FileCode2 aria-hidden="true" className="h-3.5 w-3.5 text-primary" />
                <span>Form Security Findings</span>
              </h3>
              <dl className="grid grid-cols-2 gap-2 text-xs">
                <TelemetryDatum
                  label="Total Forms"
                  value={String(assessment.behaviorTelemetry.forms.totalForms)}
                />
                <TelemetryDatum
                  label="Password Forms"
                  value={String(assessment.behaviorTelemetry.forms.passwordFormCount)}
                />
                <TelemetryDatum
                  label="Cross-Domain Actions"
                  value={String(
                    assessment.behaviorTelemetry.forms.crossRegistrableDomainFormCount,
                  )}
                />
                <TelemetryDatum
                  label="Insecure HTTP Actions"
                  value={String(assessment.behaviorTelemetry.forms.httpFormActionCount)}
                />
                <TelemetryDatum
                  label="Dynamic Forms"
                  value={String(
                    assessment.behaviorTelemetry.forms.dynamicallyInsertedFormCount,
                  )}
                />
                <TelemetryDatum
                  label="Unusual Schemes"
                  value={String(
                    assessment.behaviorTelemetry.forms.unusualFormActionCount,
                  )}
                />
              </dl>
            </div>

            <div className="rounded-md border border-outline-variant bg-surface-container-low p-4">
              <h3 className="mb-2.5 flex items-center gap-1.5 border-b border-outline-variant/80 pb-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface">
                <Layers aria-hidden="true" className="h-3.5 w-3.5 text-primary" />
                <span>Iframe Analysis</span>
              </h3>
              <dl className="grid grid-cols-2 gap-2 text-xs">
                <TelemetryDatum
                  label="Total Iframes"
                  value={String(assessment.behaviorTelemetry.iframes.totalIframes)}
                />
                <TelemetryDatum
                  label="Same-Domain"
                  value={String(
                    assessment.behaviorTelemetry.iframes.sameDomainIframeCount,
                  )}
                />
                <TelemetryDatum
                  label="Third-Party"
                  value={String(
                    assessment.behaviorTelemetry.iframes.thirdPartyIframeCount,
                  )}
                />
                <TelemetryDatum
                  label="Hidden Third-Party"
                  value={String(
                    assessment.behaviorTelemetry.iframes.hiddenThirdPartyIframeCount,
                  )}
                />
                <TelemetryDatum
                  label="Dynamic Iframes"
                  value={String(
                    assessment.behaviorTelemetry.iframes.dynamicallyInsertedIframeCount,
                  )}
                />
                <TelemetryDatum
                  label="Suspicious Schemes"
                  value={String(
                    assessment.behaviorTelemetry.iframes.suspiciousSchemeIframeCount,
                  )}
                />
              </dl>
            </div>
          </div>

          <div className="grid gap-3 md:grid-cols-2">
            <div className="rounded-md border border-outline-variant bg-surface-container-low p-4">
              <h3 className="mb-2.5 flex items-center gap-1.5 border-b border-outline-variant/80 pb-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface">
                <Globe aria-hidden="true" className="h-3.5 w-3.5 text-primary" />
                <span>External Resource Analysis</span>
              </h3>
              <dl className="grid grid-cols-2 gap-2 text-xs">
                <TelemetryDatum
                  label="External Scripts"
                  value={String(
                    assessment.behaviorTelemetry.resources.externalScriptCount,
                  )}
                />
                <TelemetryDatum
                  label="External Stylesheets"
                  value={String(
                    assessment.behaviorTelemetry.resources.externalStylesheetCount,
                  )}
                />
                <TelemetryDatum
                  label="Mixed Active Content"
                  value={String(
                    assessment.behaviorTelemetry.resources.mixedContentResourceCount,
                  )}
                />
                <TelemetryDatum
                  label="Unique Origins"
                  value={String(
                    assessment.behaviorTelemetry.resources.uniqueExternalOrigins.length,
                  )}
                />
              </dl>
              {assessment.behaviorTelemetry.resources.uniqueExternalOrigins.length > 0 && (
                <div className="mt-2.5 flex flex-wrap gap-1">
                  {assessment.behaviorTelemetry.resources.uniqueExternalOrigins
                    .slice(0, 6)
                    .map((origin) => (
                      <span
                        key={origin}
                        className="rounded-sm border border-outline-variant bg-surface-container-lowest px-1.5 py-0.5 font-mono text-[10px] text-on-surface-variant"
                      >
                        {origin}
                      </span>
                    ))}
                </div>
              )}
            </div>

            <div className="rounded-md border border-outline-variant bg-surface-container-low p-4">
              <h3 className="mb-2.5 flex items-center gap-1.5 border-b border-outline-variant/80 pb-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface">
                <Navigation aria-hidden="true" className="h-3.5 w-3.5 text-primary" />
                <span>Navigation & Active Protection</span>
              </h3>
              <dl className="grid grid-cols-2 gap-2 text-xs">
                <TelemetryDatum
                  label="Observed Redirects"
                  value={String(
                    assessment.behaviorTelemetry.navigation?.observedRedirectCount ?? 0,
                  )}
                />
                <TelemetryDatum
                  label="Cross-Domain Jumps"
                  value={String(
                    assessment.behaviorTelemetry.navigation?.crossDomainTransitionCount ?? 0,
                  )}
                />
                <TelemetryDatum
                  label="SPA Transitions"
                  value={String(
                    assessment.behaviorTelemetry.navigation?.spaNavigationCount ?? 0,
                  )}
                />
                <TelemetryDatum
                  label="Warning Status"
                  value={
                    assessment.behaviorTelemetry.protection?.warningBannerTriggered
                      ? 'Banner Shown'
                      : assessment.behaviorTelemetry.protection?.browserNotificationSent
                        ? 'Alert Sent'
                        : 'Inactive'
                  }
                />
              </dl>
              {assessment.behaviorTelemetry.evasion && (
                <div className="mt-2.5 grid grid-cols-2 gap-2 border-t border-outline-variant/60 pt-2.5 text-xs">
                  <TelemetryDatum
                    label="Title Brand Mismatch"
                    value={
                      assessment.behaviorTelemetry.evasion.titleBrandMismatchCandidate ??
                      'None'
                    }
                  />
                  <TelemetryDatum
                    label="Clickjacking Overlays"
                    value={String(
                      assessment.behaviorTelemetry.evasion.transparentOverlayCount,
                    )}
                  />
                  <TelemetryDatum
                    label="Blob/Data Forms"
                    value={String(
                      assessment.behaviorTelemetry.evasion.blobOrDataFormCount,
                    )}
                  />
                  <TelemetryDatum
                    label="Clipboard / Action Hook"
                    value={
                      assessment.behaviorTelemetry.evasion.clipboardHijackDetected ||
                      assessment.behaviorTelemetry.evasion.formActionRewritten
                        ? 'Detected'
                        : 'None'
                    }
                  />
                </div>
              )}

              {assessment.behaviorTelemetry.correlation && (
                <p className="mt-2.5 rounded-sm border border-outline-variant bg-surface-container-lowest px-2.5 py-2 text-[11px] text-on-surface-variant">
                  <strong className="text-on-surface">Behavior Correlation:</strong>{' '}
                  {assessment.behaviorTelemetry.correlation.summary}
                </p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Threat Intelligence Results */}
      {!compact && assessment.threatIntelResults && assessment.threatIntelResults.length > 0 && (
        <div className="rounded-md border border-outline-variant bg-surface-container-low p-4">
          <h3 className="mb-2.5 flex items-center gap-1.5 border-b border-outline-variant/80 pb-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface">
            <Database aria-hidden="true" className="h-3.5 w-3.5 text-primary" />
            <span>Threat Intelligence Results</span>
          </h3>
          <ul className="divide-y divide-outline-variant border border-outline-variant bg-surface-container-lowest">
            {assessment.threatIntelResults.map((provider) => (
              <li
                key={provider.providerId}
                className="flex flex-wrap items-start justify-between gap-2 p-3 text-xs"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <p className="font-semibold text-on-surface">{provider.providerName}</p>
                    {provider.matchType && provider.matchType !== 'none' && (
                      <Badge tone="info">
                        {provider.matchType === 'exact_url' ? 'Exact URL Match' : 'Domain Match'}
                      </Badge>
                    )}
                    {provider.freshness && provider.providerId !== 'local-user-rules' && (
                      <Badge
                        tone={
                          provider.freshness === 'fresh'
                            ? 'success'
                            : provider.freshness === 'stale'
                              ? 'warning'
                              : 'neutral'
                        }
                      >
                        {provider.freshness}
                      </Badge>
                    )}
                  </div>
                  <p className="text-[11px] text-on-surface-variant">{provider.note}</p>
                  {provider.feedTimestamp && (
                    <p className="font-mono text-[10px] text-outline">
                      Feed timestamp: {formatTimestamp(provider.feedTimestamp)}
                    </p>
                  )}
                </div>
                <Badge
                  tone={
                    provider.reputation === 'malicious' || provider.status === 'matched'
                      ? 'danger'
                      : provider.reputation === 'stale'
                        ? 'warning'
                        : provider.reputation === 'not_listed' ||
                            provider.status === 'no_match'
                          ? 'success'
                          : 'neutral'
                  }
                >
                  {(provider.reputation ?? provider.status).replace('_', ' ')}
                </Badge>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Pipeline Module Execution */}
      {!compact && (
        <div className="rounded-md border border-outline-variant bg-surface-container-low p-4">
          <h3 className="mb-2.5 border-b border-outline-variant/80 pb-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface">
            Module Execution Pipeline
          </h3>
          <ul className="divide-y divide-outline-variant border border-outline-variant bg-surface-container-lowest">
            {assessment.moduleSummaries.map((mod, idx) => {
              const badge = getLifecycleBadge(mod.lifecycle);
              return (
                <li
                  key={mod.moduleId}
                  className="flex items-start justify-between gap-2 px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <p className="font-semibold text-on-surface">
                      <span className="mr-2 font-mono text-[10px] text-outline">
                        MOD-0{idx + 1}
                      </span>
                      {mod.displayName}
                    </p>
                    <p className="mt-0.5 text-[11px] text-on-surface-variant">{mod.summary}</p>
                  </div>
                  <Badge tone={badge.tone} className="shrink-0">
                    {badge.label}
                  </Badge>
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {!compact && assessment.limitations.length > 0 && (
        <div className="rounded-md border border-outline-variant bg-surface-container-lowest p-3 text-[11px] text-on-surface-variant">
          <div className="mb-1 flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-on-surface">
            <Info aria-hidden="true" className="h-3.5 w-3.5 text-secondary" />
            <span>Scope & Platform Boundaries</span>
          </div>
          <ul className="list-disc space-y-1 pl-4">
            {assessment.limitations.map((note) => (
              <li key={note}>{note}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function TelemetryDatum({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-sm border border-outline-variant bg-surface-container-lowest px-2.5 py-2">
      <dt className="font-mono text-[10px] uppercase tracking-wider text-outline">{label}</dt>
      <dd className="mt-0.5 truncate font-mono text-xs font-medium text-on-surface">{value}</dd>
    </div>
  );
}
