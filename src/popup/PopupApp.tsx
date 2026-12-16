import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  ExternalLink,
  Globe,
  Lock,
  ScanSearch,
  Settings,
  ShieldCheck,
} from 'lucide-react';
import { Badge } from '@/components/Badge';
import { BrandMark } from '@/components/BrandMark';
import { RiskGauge } from '@/components/RiskGauge';
import {
  formatTimestamp,
  getSeverityBadge,
  getVerdictMeta,
} from '@/components/verdictMeta';
import { getVerifiedChecks } from '@/scoring/verifiedChecks';
import { t } from '@/shared/i18n';
import { sendRuntimeMessage } from '@/shared/messages';
import type { ExplainableAssessment } from '@/shared/types';
import { isInspectableUrl, parseUrlSafely } from '@/shared/urlUtils';

interface ActiveTabInfo {
  id?: number;
  url?: string;
}

type ScanStatus = 'idle' | 'loading' | 'scanning' | 'ready' | 'error';

export function PopupApp() {
  const [activeTab, setActiveTab] = useState<ActiveTabInfo | null>(null);
  const [assessment, setAssessment] = useState<ExplainableAssessment | null>(null);
  const [scanStatus, setScanStatus] = useState<ScanStatus>('loading');
  const [error, setError] = useState<string | null>(null);

  const loadCurrentTab = useCallback(async () => {
    setScanStatus('loading');
    setError(null);

    try {
      const searchParams = new URLSearchParams(window.location.search);
      const explicitUrl = searchParams.get('targetUrl') ?? undefined;
      const autoScan = searchParams.get('autoScan') === '1';
      const explicitTabIdParam = searchParams.get('tabId');
      const explicitTabId = explicitTabIdParam ? Number(explicitTabIdParam) : undefined;

      let tabInfo: ActiveTabInfo | null = null;
      if (explicitUrl || explicitTabId !== undefined) {
        tabInfo = { id: explicitTabId, url: explicitUrl };
      } else if (typeof chrome !== 'undefined' && chrome.tabs?.query) {
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        const tab = tabs[0];
        tabInfo = tab ? { id: tab.id, url: tab.url } : null;
      }

      setActiveTab(tabInfo);

      if (explicitUrl && autoScan) {
        setScanStatus('scanning');
        const preRes = await sendRuntimeMessage({
          type: 'PRE_SCAN_URL',
          payload: { url: explicitUrl },
        });
        if (preRes.ok && preRes.assessment) {
          setAssessment(preRes.assessment);
          setScanStatus('ready');
          return;
        }
      }

      if (tabInfo?.id !== undefined) {
        const cached = await sendRuntimeMessage({
          type: 'GET_TAB_ASSESSMENT',
          payload: { tabId: tabInfo.id },
        });
        const activeParsed = tabInfo.url ? parseUrlSafely(tabInfo.url) : null;
        const matchesTabOrigin =
          !activeParsed ||
          (cached.ok && cached.assessment && cached.assessment.origin === activeParsed.origin);
        if (cached.ok && cached.assessment && matchesTabOrigin) {
          setAssessment(cached.assessment);
          setScanStatus('ready');
          return;
        }
      }

      setScanStatus('idle');
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to read active tab context.',
      );
      setScanStatus('error');
    }
  }, []);

  useEffect(() => {
    void loadCurrentTab();
  }, [loadCurrentTab]);

  useEffect(() => {
    if (
      typeof chrome === 'undefined' ||
      !chrome.storage?.onChanged ||
      activeTab?.id === undefined
    ) {
      return;
    }
    const listener = (
      changes: Record<string, chrome.storage.StorageChange>,
      areaName: string,
    ) => {
      if (areaName !== 'local' || !changes['phishguard:tabCache']) {
        return;
      }
      const nextCache = changes['phishguard:tabCache'].newValue as
        | Record<string, ExplainableAssessment>
        | undefined;
      const updated = nextCache?.[String(activeTab.id)];
      if (updated) {
        setAssessment(updated);
        setScanStatus('ready');
      }
    };
    chrome.storage.onChanged.addListener(listener);
    return () => {
      chrome.storage.onChanged.removeListener(listener);
    };
  }, [activeTab?.id]);

  async function handleQuickRule(list: 'allowlist' | 'blocklist') {
    const domain = assessment?.hostname || parsedCurrent?.hostname;
    if (!domain) {
      return;
    }
    setError(null);
    const ruleRes = await sendRuntimeMessage({
      type: 'UPDATE_USER_RULES',
      payload: { action: 'add', list, domain },
    });
    if (!ruleRes.ok) {
      setError(ruleRes.error ?? 'Failed to update rule.');
      return;
    }
    const searchParams = new URLSearchParams(window.location.search);
    const isPreScanLink = Boolean(searchParams.get('targetUrl')) && activeTab?.id === undefined;
    if (isPreScanLink && currentUrl) {
      const preRes = await sendRuntimeMessage({
        type: 'PRE_SCAN_URL',
        payload: { url: currentUrl },
      });
      if (preRes.ok && preRes.assessment) {
        setAssessment(preRes.assessment);
      }
      return;
    }
    await handleScanWebsite();
  }

  async function handleScanWebsite() {
    setScanStatus('scanning');
    setError(null);
    try {
      const response = await sendRuntimeMessage({
        type: 'SCAN_ACTIVE_TAB',
        payload: {
          tabId: activeTab?.id,
          url: activeTab?.url,
        },
      });
      if (!response.ok || !response.assessment) {
        setError(response.error ?? 'Website scan failed.');
        setScanStatus('error');
        return;
      }
      setAssessment(response.assessment);
      setScanStatus('ready');
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to communicate with service worker.',
      );
      setScanStatus('error');
    }
  }

  function openDashboard() {
    if (typeof chrome !== 'undefined' && chrome.tabs?.create) {
      void chrome.tabs.create({ url: chrome.runtime.getURL('dashboard.html') });
    }
  }

  function openSettings() {
    if (typeof chrome !== 'undefined' && chrome.runtime?.openOptionsPage) {
      void chrome.runtime.openOptionsPage();
    }
  }

  const currentUrl = assessment?.url ?? activeTab?.url ?? '';
  const parsedCurrent = currentUrl ? parseUrlSafely(currentUrl) : null;
  const currentDomain =
    assessment?.hostname || parsedCurrent?.hostname || 'No active site';
  const inspectable = currentUrl ? isInspectableUrl(currentUrl) : false;

  const statusMeta = getScanStatusBadge(scanStatus, inspectable, Boolean(currentUrl));
  const verdictMeta = assessment ? getVerdictMeta(assessment.verdict) : null;

  return (
    <main className="w-[390px] max-w-full bg-background text-on-surface">
      {/* Tactical HUD Top Header */}
      <header className="flex items-center justify-between border-b border-outline-variant bg-surface-container-lowest px-4 py-3">
        <BrandMark compact />
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            title="Open Settings"
            aria-label="Open Settings"
            onClick={openSettings}
            className="inline-flex h-8 w-8 items-center justify-center rounded border border-outline-variant bg-surface-container-low text-on-surface-variant transition-colors hover:bg-surface-container-high hover:text-on-surface"
          >
            <Settings aria-hidden="true" className="h-4 w-4" />
          </button>
        </div>
      </header>

      <div className="space-y-3 p-3.5">
        {/* Target Surface Card */}
        <section className="rounded-md border border-outline-variant bg-surface-container-low p-3.5">
          <div className="flex items-center justify-between gap-2 border-b border-outline-variant/80 pb-2">
            <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-widest text-on-surface-variant">
              <Globe aria-hidden="true" className="h-3.5 w-3.5 text-primary" />
              <span>Target Surface</span>
            </div>
            <Badge tone={statusMeta.tone}>{statusMeta.label}</Badge>
          </div>

          <div className="mt-2.5">
            <p className="truncate font-mono text-sm font-semibold text-on-surface">
              {currentDomain}
            </p>
            <p
              className="mt-0.5 truncate font-mono text-[11px] text-outline"
              title={currentUrl}
            >
              {currentUrl || 'Open an HTTP or HTTPS tab to inspect.'}
            </p>
          </div>

          <div className="mt-3 flex items-center gap-2">
            <button
              type="button"
              disabled={scanStatus === 'scanning' || scanStatus === 'loading'}
              onClick={() => void handleScanWebsite()}
              className="inline-flex flex-1 items-center justify-center gap-1.5 rounded bg-primary px-3 py-2 text-xs font-semibold text-[#04140D] transition-colors hover:bg-[#34D399] disabled:cursor-not-allowed disabled:opacity-50"
            >
              <ScanSearch
                aria-hidden="true"
                className={`h-3.5 w-3.5 ${
                  scanStatus === 'scanning' ? 'animate-pulse' : ''
                }`}
              />
              {scanStatus === 'scanning' ? t('popupScanningButton') : t('popupScanButton')}
            </button>
            <button
              type="button"
              onClick={openDashboard}
              className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container-high px-3 py-2 text-xs font-semibold text-on-surface transition-colors hover:bg-surface-container-highest"
            >
              <span>{t('popupOpenDashboard')}</span>
              <ExternalLink aria-hidden="true" className="h-3.5 w-3.5 text-on-surface-variant" />
            </button>
          </div>

          {scanStatus !== 'loading' && currentUrl && !inspectable && (
            <p className="mt-2.5 rounded-sm border border-warning/40 bg-warning-container/40 px-2.5 py-1.5 text-[11px] text-on-warning-container">
              {t('popupUnsupportedPage')}
            </p>
          )}
        </section>

        {/* Error Banner */}
        {error && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-md border border-error/50 bg-error-container/50 p-3 text-xs text-on-error-container"
          >
            <AlertCircle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-error" />
            <span>{error}</span>
          </div>
        )}

        <div aria-live="polite" className="sr-only">
          {scanStatus === 'scanning'
            ? t('popupScanningButton')
            : assessment
              ? `Scan complete: ${assessment.hostname}, ${verdictMeta?.label ?? ''}`
              : ''}
        </div>

        {/* Loading / Idle / Verdict Telemetry */}
        {scanStatus === 'loading' ? (
          <div className="rounded-md border border-outline-variant bg-surface-container-low p-5 text-center font-mono text-xs text-on-surface-variant">
            Connecting to PhishGuard MV3 worker…
          </div>
        ) : assessment && verdictMeta ? (
          <div className="space-y-3">
            {/* Risk Score & Verdict */}
            <section className="rounded-md border border-outline-variant bg-surface-container-low p-3.5">
              <div className="flex items-center justify-between gap-3">
                <div className="min-w-0 flex-1 space-y-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone={verdictMeta.tone}>{verdictMeta.label}</Badge>
                    <Badge
                      tone={assessment.protocol === 'https' ? 'success' : 'warning'}
                    >
                      <Lock aria-hidden="true" className="h-3 w-3" />
                      {assessment.protocol.toUpperCase()}
                    </Badge>
                    {assessment.officialBrandName && (
                      <Badge tone="success">
                        <ShieldCheck aria-hidden="true" className="h-3 w-3" />
                        Official {assessment.officialBrandName}
                      </Badge>
                    )}
                    {assessment.behaviorTelemetry?.protection?.warningBannerTriggered && (
                      <Badge tone="danger">Warning Active</Badge>
                    )}
                  </div>

                  <p className="text-xs leading-relaxed text-on-surface-variant">
                    {assessment.summary}
                  </p>

                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 font-mono text-[10px] text-outline">
                      <Clock aria-hidden="true" className="h-3 w-3" />
                      <span>SCANNED {formatTimestamp(assessment.evaluatedAt)}</span>
                    </div>
                    {assessment.hostname && (
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => void handleQuickRule('allowlist')}
                          className="rounded-sm border border-primary/40 bg-primary/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-primary hover:bg-primary/20"
                        >
                          {t('quickTrustSite')}
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleQuickRule('blocklist')}
                          className="rounded-sm border border-error/40 bg-error/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-error hover:bg-error/20"
                        >
                          {t('quickBlockSite')}
                        </button>
                      </div>
                    )}
                  </div>
                </div>

                <div className="shrink-0 rounded-sm border border-outline-variant bg-surface-container-lowest px-3 py-2">
                  <RiskGauge
                    score={assessment.score}
                    verdict={assessment.verdict}
                    confidence={assessment.confidence ?? null}
                    compact
                  />
                </div>
              </div>
            </section>

            {/* Detected Signals Preview */}
            <section className="rounded-md border border-outline-variant bg-surface-container-low p-3.5">
              <div className="mb-2 flex items-center justify-between border-b border-outline-variant/80 pb-2">
                <h2 className="font-mono text-[10px] font-semibold uppercase tracking-widest text-on-surface-variant">
                  Security Findings Preview
                </h2>
                {assessment.pageSignals && (
                  <span className="font-mono text-[10px] tabular-nums text-outline">
                    {assessment.pageSignals.formCount}F ·{' '}
                    {assessment.pageSignals.iframeCount}I ·{' '}
                    {assessment.pageSignals.hasPasswordInput ? 'PW' : 'NO-PW'}
                  </span>
                )}
              </div>

              {assessment.signals.length === 0 ? (
                <div className="space-y-2">
                  <div className="flex items-start gap-2 rounded-sm border border-dashed border-outline-variant bg-surface-container-lowest p-2.5 text-[11px] text-on-surface-variant">
                    <CheckCircle2 aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0 text-primary" />
                    <span>
                      No rule findings emitted. Structural URL, domain, and DOM telemetry captured locally.
                    </span>
                  </div>
                  {getVerifiedChecks(assessment).length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {getVerifiedChecks(assessment)
                        .slice(0, 4)
                        .map((check) => (
                          <span
                            key={check.id}
                            title={check.detail}
                            className="inline-flex items-center gap-1 rounded-sm border border-primary/30 bg-primary/10 px-2 py-0.5 font-mono text-[10px] text-primary"
                          >
                            <CheckCircle2 aria-hidden="true" className="h-2.5 w-2.5" />
                            {check.label}
                          </span>
                        ))}
                    </div>
                  )}
                </div>
              ) : (
                <ul className="divide-y divide-outline-variant border border-outline-variant bg-surface-container-lowest">
                  {assessment.signals.slice(0, 3).map((signal) => {
                    const sev = getSeverityBadge(signal.severity);
                    return (
                      <li
                        key={signal.id}
                        className="flex items-center justify-between gap-2 px-2.5 py-2 text-xs"
                      >
                        <span className="truncate font-medium text-on-surface">
                          {signal.title}
                        </span>
                        <Badge tone={sev.tone}>{sev.label}</Badge>
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>
          </div>
        ) : (
          <section className="rounded-md border border-outline-variant bg-surface-container-low p-3.5 text-xs text-on-surface-variant">
            <p className="font-headline font-semibold text-on-surface">Ready to Inspect</p>
            <p className="mt-1 leading-relaxed">
              Select <strong className="text-on-surface">Scan Website</strong> to run URL lexical scoring, domain parsing, brand impersonation analysis, and privacy-safe DOM telemetry.
            </p>
          </section>
        )}

        {/* Privacy Status Bar */}
        <footer className="flex items-center justify-between gap-2 rounded-sm border border-outline-variant bg-surface-container-lowest px-3 py-2 text-[11px] text-on-surface-variant">
          <span className="flex min-w-0 flex-1 items-center gap-1.5 text-on-surface">
            <ShieldCheck aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-primary" />
            <span className="truncate">{t('popupInspectablePrivacy')}</span>
          </span>
          <span className="shrink-0 font-mono text-[10px] font-semibold text-primary">
            MV3
          </span>
        </footer>
      </div>
    </main>
  );
}

function getScanStatusBadge(
  status: ScanStatus,
  inspectable: boolean,
  hasUrl: boolean,
): { label: string; tone: 'neutral' | 'info' | 'success' | 'warning' | 'danger' } {
  if (status === 'loading') {
    return { label: 'Initializing', tone: 'info' };
  }
  if (status === 'scanning') {
    return { label: 'Scanning', tone: 'info' };
  }
  if (status === 'error') {
    return { label: 'Scan Error', tone: 'danger' };
  }
  if (hasUrl && !inspectable) {
    return { label: 'Excluded', tone: 'warning' };
  }
  if (status === 'ready') {
    return { label: 'Scan Complete', tone: 'success' };
  }
  return { label: 'Ready', tone: 'neutral' };
}
