import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import {
  Activity,
  CheckCircle2,
  Cpu,
  FileSearch,
  History,
  LayoutDashboard,
  RefreshCw,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Trash2,
} from 'lucide-react';
import { Badge } from '@/components/Badge';
import { BrandMark } from '@/components/BrandMark';
import { Card } from '@/components/Card';
import { PrivacyNotice } from '@/components/PrivacyNotice';
import {
  RiskDistributionChart,
  computeRiskDistribution,
} from '@/components/RiskDistributionChart';
import { ThreatIntelPanel } from '@/components/ThreatIntelPanel';
import { TransparencyAuditModal } from '@/components/TransparencyAuditModal';
import { WebsiteAnalysisView } from '@/components/WebsiteAnalysisView';
import {
  formatTimestamp,
  getImplementationStageMeta,
  getLifecycleBadge,
  getVerdictMeta,
} from '@/components/verdictMeta';
import { serializeSingleAssessmentReport } from '@/scoring/verifiedChecks';
import { SettingsPanel } from '@/settings/SettingsPanel';
import {
  DEFAULT_SETTINGS,
  DEFAULT_USER_RULES,
  MODULE_CATALOG,
} from '@/shared/constants';
import { t } from '@/shared/i18n';
import { sendRuntimeMessage } from '@/shared/messages';
import type {
  CustomBrandEntry,
  DismissedWarningEntry,
  DownloadRiskRecord,
  ExtensionSettings,
  ModuleDescriptor,
  RiskVerdict,
  ScanHistoryEntry,
  ThreatProviderStatus,
  UserRuleLists,
} from '@/shared/types';

type DashboardTab =
  | 'overview'
  | 'history'
  | 'analysis'
  | 'modules'
  | 'settings';

const DASHBOARD_TABS: DashboardTab[] = [
  'overview',
  'history',
  'analysis',
  'modules',
  'settings',
];

const TAB_TITLES: Record<DashboardTab, { code: string; title: string }> = {
  overview: { code: '01 // TELEMETRY', title: 'Security Overview' },
  history: { code: '02 // AUDIT LEDGER', title: 'Scan History' },
  analysis: { code: '03 // FORENSIC TRACE', title: 'Website Security Analysis' },
  modules: { code: '04 // PIPELINE & INTEL', title: 'Detection Modules & Threat Feeds' },
  settings: { code: '05 // POLICY & PORTABILITY', title: 'Settings & Protection Policies' },
};

type VerdictFilter = 'all' | 'safe' | 'suspicious' | 'malicious' | 'not_evaluated';

export function DashboardApp() {
  const initialParams =
    typeof window !== 'undefined' ? new URLSearchParams(window.location.search) : null;
  const requestedTab = initialParams?.get('tab');
  const requestedAssessmentId = initialParams?.get('assessmentId');

  const [activeTab, setActiveTab] = useState<DashboardTab>(
    requestedTab === 'analysis' ||
      requestedTab === 'history' ||
      requestedTab === 'modules' ||
      requestedTab === 'settings'
      ? requestedTab
      : 'overview',
  );
  const [settings, setSettings] = useState<ExtensionSettings>(DEFAULT_SETTINGS);
  const [rules, setRules] = useState<UserRuleLists>(DEFAULT_USER_RULES);
  const [history, setHistory] = useState<ScanHistoryEntry[]>([]);
  const [modules, setModules] = useState<ModuleDescriptor[]>(MODULE_CATALOG);
  const [providers, setProviders] = useState<ThreatProviderStatus[]>([]);
  const [dismissedWarnings, setDismissedWarnings] = useState<DismissedWarningEntry[]>([]);
  const [customBrands, setCustomBrands] = useState<CustomBrandEntry[]>([]);
  const [downloadAlerts, setDownloadAlerts] = useState<DownloadRiskRecord[]>([]);
  const [urlhausKeyConfigured, setUrlhausKeyConfigured] = useState(false);
  const [auditModalOpen, setAuditModalOpen] = useState(false);
  const tabButtonRefs = useRef<Partial<Record<DashboardTab, HTMLButtonElement | null>>>({});
  const loadSeqRef = useRef(0);
  const [refreshingFeeds, setRefreshingFeeds] = useState(false);
  const [selectedEntry, setSelectedEntry] = useState<ScanHistoryEntry | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilter>('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadDashboard = useCallback(async () => {
    const seq = ++loadSeqRef.current;
    setLoading(true);
    setError(null);
    try {
      const response = await sendRuntimeMessage({ type: 'GET_DASHBOARD_STATE' });
      if (seq !== loadSeqRef.current) {
        return;
      }
      if (response.ok) {
        setSettings(response.settings);
        setRules(response.rules);
        setHistory(response.history);
        setModules(response.modules);
        setProviders(response.threatProviders);
        setDismissedWarnings(response.dismissedWarnings);
        setCustomBrands(response.customBrands);
        setDownloadAlerts(response.downloadAlerts ?? []);
        setUrlhausKeyConfigured(response.urlhausKeyConfigured);
        setSelectedEntry((prev) => {
          if (requestedAssessmentId) {
            const requested = response.history.find(
              (item) => item.id === requestedAssessmentId,
            );
            if (requested) {
              return requested;
            }
          }
          if (prev) {
            return (
              response.history.find((item) => item.id === prev.id) ??
              response.history[0] ??
              null
            );
          }
          return response.history[0] ?? null;
        });
      }
    } catch (err) {
      if (seq === loadSeqRef.current) {
        setError(
          err instanceof Error
            ? err.message
            : 'Unable to load dashboard state from extension background.',
        );
      }
    } finally {
      if (seq === loadSeqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  useEffect(() => {
    if (typeof chrome === 'undefined' || !chrome.storage?.onChanged) {
      return;
    }
    const listener = (
      changes: Record<string, chrome.storage.StorageChange>,
      areaName: string,
    ) => {
      if (areaName !== 'local') {
        return;
      }
      if (changes['phishguard:history']?.newValue && Array.isArray(changes['phishguard:history'].newValue)) {
        const nextHistory = changes['phishguard:history'].newValue as ScanHistoryEntry[];
        setHistory(nextHistory);
        setSelectedEntry((prev) =>
          prev
            ? (nextHistory.find((item) => item.id === prev.id) ?? nextHistory[0] ?? null)
            : (nextHistory[0] ?? null),
        );
      }
      if (changes['phishguard:settings']?.newValue) {
        setSettings((prev) => ({
          ...prev,
          ...(changes['phishguard:settings']!.newValue as ExtensionSettings),
        }));
      }
      if (changes['phishguard:rules']?.newValue) {
        setRules(changes['phishguard:rules'].newValue as UserRuleLists);
      }
      if (changes['phishguard:customBrands']?.newValue) {
        setCustomBrands(changes['phishguard:customBrands'].newValue as CustomBrandEntry[]);
      }
      if (changes['phishguard:dismissedWarnings']?.newValue) {
        setDismissedWarnings(
          changes['phishguard:dismissedWarnings'].newValue as DismissedWarningEntry[],
        );
      }
      if (changes['phishguard:downloadAlerts']?.newValue) {
        setDownloadAlerts(
          changes['phishguard:downloadAlerts'].newValue as DownloadRiskRecord[],
        );
      }
    };
    chrome.storage.onChanged.addListener(listener);
    return () => {
      chrome.storage.onChanged.removeListener(listener);
    };
  }, []);

  async function handleQuickRule(list: 'allowlist' | 'blocklist', domain: string) {
    const res = await sendRuntimeMessage({
      type: 'UPDATE_USER_RULES',
      payload: { action: 'add', list, domain },
    });
    if (res.ok) {
      setRules(res.rules);
    }
  }

  async function handleQuickProtectBrand(domain: string) {
    const label = domain.split('.')[0] || domain;
    const brandName = label.charAt(0).toUpperCase() + label.slice(1);
    const res = await sendRuntimeMessage({
      type: 'SAVE_CUSTOM_BRAND',
      payload: {
        brandName,
        officialDomain: domain,
        aliases: [label.toLowerCase()],
      },
    });
    if (res.ok) {
      setCustomBrands(res.customBrands);
    }
  }

  async function handleClearDownloadAlerts() {
    await sendRuntimeMessage({ type: 'CLEAR_DOWNLOAD_ALERTS' });
    setDownloadAlerts([]);
  }

  async function handleRescanSite(url: string) {
    const res = await sendRuntimeMessage({
      type: 'PRE_SCAN_URL',
      payload: { url },
    });
    if (res.ok && res.assessment) {
      setSelectedEntry(res.assessment);
    }
  }

  function handleExportSiteReport(assessment: ScanHistoryEntry) {
    const content = serializeSingleAssessmentReport(assessment, settings);
    const blob = new Blob([content], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `phishguard-report-${(assessment.hostname || 'site').replace(/[^a-z0-9.-]/gi, '_')}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function handleClearHistory() {
    await sendRuntimeMessage({ type: 'CLEAR_HISTORY' });
    setSelectedEntry(null);
    await loadDashboard();
  }

  async function handleRefreshFeeds(providerId?: string) {
    setRefreshingFeeds(true);
    try {
      if (
        settings.externalThreatIntelOptIn &&
        typeof chrome !== 'undefined' &&
        chrome.permissions?.request
      ) {
        const origins: string[] = [];
        if (
          (!providerId || providerId === 'openphish-community') &&
          settings.enabledThreatProviders?.openphish
        ) {
          origins.push('https://openphish.com/*');
        }
        if (
          (!providerId || providerId === 'urlhaus-abusech') &&
          settings.enabledThreatProviders?.urlhaus
        ) {
          origins.push('https://urlhaus-api.abuse.ch/*');
        }
        if (origins.length > 0) {
          const already = chrome.permissions.contains
            ? await chrome.permissions.contains({ origins }).catch(() => false)
            : false;
          if (!already) {
            await Promise.race([
              chrome.permissions.request({ origins }).catch(() => false),
              new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 30_000)),
            ]);
          }
        }
      }

      const refreshSeq = ++loadSeqRef.current;
      const response = await sendRuntimeMessage({
        type: 'REFRESH_THREAT_FEEDS',
        payload: providerId ? { providerId } : undefined,
      });
      if (refreshSeq === loadSeqRef.current) {
        setProviders(response.threatProviders);
      }
    } finally {
      setRefreshingFeeds(false);
    }
  }

  async function handleClearThreatCaches(providerId?: string) {
    const clearSeq = ++loadSeqRef.current;
    const response = await sendRuntimeMessage({
      type: 'CLEAR_THREAT_CACHE',
      payload: providerId ? { providerId } : undefined,
    });
    if (response.ok && clearSeq === loadSeqRef.current) {
      setProviders(response.threatProviders);
    }
  }

  function inspectEntry(entry: ScanHistoryEntry) {
    setSelectedEntry(entry);
    setActiveTab('analysis');
  }

  const distribution = useMemo(() => computeRiskDistribution(history), [history]);

  const filteredHistory = useMemo(() => {
    const normalizedQuery = searchQuery.trim().toLowerCase();
    return history.filter((entry) => {
      const matchesFilter = matchesVerdictFilter(entry.verdict, verdictFilter);
      if (!matchesFilter) {
        return false;
      }
      if (!normalizedQuery) {
        return true;
      }
      return (
        entry.hostname.toLowerCase().includes(normalizedQuery) ||
        entry.url.toLowerCase().includes(normalizedQuery)
      );
    });
  }, [history, searchQuery, verdictFilter]);

  function handleTabKeyDown(event: KeyboardEvent<HTMLButtonElement>, currentTab: DashboardTab) {
    const idx = DASHBOARD_TABS.indexOf(currentTab);
    if (idx === -1) {
      return;
    }
    let nextTab: DashboardTab | null = null;
    if (event.key === 'ArrowRight') {
      nextTab = DASHBOARD_TABS[(idx + 1) % DASHBOARD_TABS.length] ?? null;
    } else if (event.key === 'ArrowLeft') {
      nextTab =
        DASHBOARD_TABS[(idx - 1 + DASHBOARD_TABS.length) % DASHBOARD_TABS.length] ?? null;
    } else if (event.key === 'Home') {
      nextTab = DASHBOARD_TABS[0] ?? null;
    } else if (event.key === 'End') {
      nextTab = DASHBOARD_TABS[DASHBOARD_TABS.length - 1] ?? null;
    }
    if (nextTab) {
      event.preventDefault();
      setActiveTab(nextTab);
      tabButtonRefs.current[nextTab]?.focus();
    }
  }

  const activeMeta = TAB_TITLES[activeTab];

  return (
    <div className="min-h-screen bg-background text-on-surface lg:flex">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-primary focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:text-on-primary"
      >
        {t('skipToMainContent')}
      </a>

      {/* Left Command Rail */}
      <aside className="flex flex-col justify-between border-b border-outline-variant bg-surface-container-lowest lg:min-h-screen lg:w-64 lg:shrink-0 lg:border-b-0 lg:border-r">
        <div>
          <div className="border-b border-outline-variant px-4 py-3.5">
            <BrandMark />
          </div>

          <div className="px-3 pt-3">
            <p className="mb-1.5 hidden px-2 font-mono text-[10px] font-semibold uppercase tracking-widest text-outline lg:block">
              SOC CONSOLE
            </p>
            <nav
              role="tablist"
              aria-label="Dashboard sections"
              className="flex gap-1 overflow-x-auto pb-2 lg:flex-col lg:overflow-x-visible lg:pb-0"
            >
              <NavTabButton
                tabId="tab-overview"
                panelId="panel-overview"
                refCallback={(el) => {
                  tabButtonRefs.current.overview = el;
                }}
                active={activeTab === 'overview'}
                onClick={() => setActiveTab('overview')}
                onKeyDown={(e) => handleTabKeyDown(e, 'overview')}
                icon={<LayoutDashboard aria-hidden="true" className="h-4 w-4" />}
                label={t('tabOverview')}
              />
              <NavTabButton
                tabId="tab-history"
                panelId="panel-history"
                refCallback={(el) => {
                  tabButtonRefs.current.history = el;
                }}
                active={activeTab === 'history'}
                onClick={() => setActiveTab('history')}
                onKeyDown={(e) => handleTabKeyDown(e, 'history')}
                icon={<History aria-hidden="true" className="h-4 w-4" />}
                label={`${t('tabHistory')} (${history.length})`}
              />
              <NavTabButton
                tabId="tab-analysis"
                panelId="panel-analysis"
                refCallback={(el) => {
                  tabButtonRefs.current.analysis = el;
                }}
                active={activeTab === 'analysis'}
                onClick={() => setActiveTab('analysis')}
                onKeyDown={(e) => handleTabKeyDown(e, 'analysis')}
                icon={<FileSearch aria-hidden="true" className="h-4 w-4" />}
                label={t('tabAnalysis')}
              />
              <NavTabButton
                tabId="tab-modules"
                panelId="panel-modules"
                refCallback={(el) => {
                  tabButtonRefs.current.modules = el;
                }}
                active={activeTab === 'modules'}
                onClick={() => setActiveTab('modules')}
                onKeyDown={(e) => handleTabKeyDown(e, 'modules')}
                icon={<Cpu aria-hidden="true" className="h-4 w-4" />}
                label={t('tabModules')}
              />
              <NavTabButton
                tabId="tab-settings"
                panelId="panel-settings"
                refCallback={(el) => {
                  tabButtonRefs.current.settings = el;
                }}
                active={activeTab === 'settings'}
                onClick={() => setActiveTab('settings')}
                onKeyDown={(e) => handleTabKeyDown(e, 'settings')}
                icon={<Settings aria-hidden="true" className="h-4 w-4" />}
                label={t('tabSettings')}
              />
            </nav>
          </div>
        </div>

        {/* Bottom Telemetry Posture Card */}
        <div className="hidden border-t border-outline-variant p-3.5 text-[11px] lg:block">
          <div className="rounded-sm border border-outline-variant bg-surface-container-low p-3 font-mono">
            <p className="text-[10px] uppercase tracking-widest text-outline">
              ENGINE POSTURE
            </p>
            <div className="mt-2 space-y-1.5 text-[11px]">
              <div className="flex items-center justify-between">
                <span className="text-on-surface-variant">Local Rules</span>
                <span className="text-on-surface">
                  {rules.allowlist.length + rules.blocklist.length}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-on-surface-variant">Custom Brands</span>
                <span className="text-on-surface">{customBrands.length}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-on-surface-variant">Ext. Feeds</span>
                <span className={settings.externalThreatIntelOptIn ? 'text-primary' : 'text-outline'}>
                  {settings.externalThreatIntelOptIn ? 'OPTED IN' : 'OFFLINE'}
                </span>
              </div>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Workspace */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="soc-header-bar flex flex-wrap items-center justify-between gap-4 px-6 py-3.5">
          <div>
            <p className="font-mono text-[10px] font-medium uppercase tracking-widest text-outline">
              {activeMeta.code}
            </p>
            <p className="font-headline text-base font-semibold tracking-tight text-on-surface">
              {activeMeta.title}
            </p>
          </div>

          <div className="flex items-center gap-2.5">
            <Badge tone={settings.navigationMonitoringEnabled ? 'success' : 'warning'}>
              {settings.navigationMonitoringEnabled
                ? 'Monitoring Active'
                : 'Monitoring Paused'}
            </Badge>
            <button
              type="button"
              onClick={() => setAuditModalOpen(true)}
              className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container-low px-3 py-1.5 text-xs font-semibold text-on-surface transition-colors hover:border-primary/50 hover:text-primary"
            >
              <ShieldCheck aria-hidden="true" className="h-3.5 w-3.5 text-primary" />
              Scoring &amp; Data Audit
            </button>
            <button
              type="button"
              onClick={() => void loadDashboard()}
              className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container-high px-3 py-1.5 text-xs font-semibold text-on-surface transition-colors hover:bg-surface-container-highest"
            >
              <RefreshCw aria-hidden="true" className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
          </div>
        </header>

        <main id="main-content" className="mx-auto w-full max-w-[1440px] flex-1 space-y-5 px-6 py-5">
          <div aria-live="polite" className="sr-only">
            {loading
              ? 'Loading dashboard state.'
              : refreshingFeeds
                ? 'Refreshing external threat intelligence feeds.'
                : ''}
          </div>
          <PrivacyNotice />

          {error && (
            <div
              role="alert"
              className="rounded-md border border-error/50 bg-error-container/50 px-4 py-3 text-xs text-on-error-container"
            >
              {error}
            </div>
          )}

          <div
            role="tabpanel"
            id={`panel-${activeTab}`}
            aria-labelledby={`tab-${activeTab}`}
          >
            {activeTab === 'overview' && (
              <div className="space-y-5">
                {/* Swiss Hairline Grid KPI Strip */}
                <div className="grid divide-y divide-outline-variant rounded-md border border-outline-variant bg-surface-container-low sm:grid-cols-2 sm:divide-x sm:divide-y-0 lg:grid-cols-4">
                  <KpiCard
                    label="Websites Scanned"
                    value={String(distribution.total)}
                    detail={`Retention cap: ${settings.maxHistoryEntries} entries`}
                    icon={<Activity aria-hidden="true" className="h-4 w-4 text-secondary" />}
                  />
                  <KpiCard
                    label="Safe Websites"
                    value={String(distribution.safe)}
                    detail="Low risk verdict"
                    icon={<ShieldCheck aria-hidden="true" className="h-4 w-4 text-primary" />}
                  />
                  <KpiCard
                    label="Suspicious Websites"
                    value={String(distribution.suspicious)}
                    detail="Moderate or elevated risk"
                    icon={<ShieldQuestion aria-hidden="true" className="h-4 w-4 text-warning" />}
                  />
                  <KpiCard
                    label="Malicious Websites"
                    value={String(distribution.malicious)}
                    detail="High risk / blocklist hits"
                    icon={<ShieldAlert aria-hidden="true" className="h-4 w-4 text-error" />}
                  />
                </div>

                <div className="grid gap-5 lg:grid-cols-12">
                  {/* Risk Distribution & Module Posture */}
                  <div className="space-y-5 lg:col-span-5">
                    <Card
                      code="SPECTRUM // VERDICTS"
                      title="Risk Distribution"
                      subtitle="Breakdown of stored scan verdicts in local storage."
                    >
                      <RiskDistributionChart counts={distribution} />
                    </Card>

                    <Card
                      code="ENGINE // MODULES"
                      title="Detection Module Status"
                      subtitle="Operational capability across pipeline modules."
                      action={
                        <button
                          type="button"
                          onClick={() => setActiveTab('modules')}
                          className="font-mono text-[11px] font-semibold uppercase tracking-wider text-primary hover:underline"
                        >
                          Inspect All
                        </button>
                      }
                    >
                      <ul className="divide-y divide-outline-variant border border-outline-variant bg-surface-container-lowest">
                        {modules.map((mod, idx) => {
                          const stage = getImplementationStageMeta(mod.implementationStage);
                          return (
                            <li
                              key={mod.id}
                              className="flex items-center justify-between gap-2 px-3 py-2 text-xs"
                            >
                              <span className="font-medium text-on-surface">
                                <span className="mr-2 font-mono text-[10px] text-outline">
                                  0{idx + 1}
                                </span>
                                {mod.name}
                              </span>
                              <Badge tone={stage.tone}>{stage.label}</Badge>
                            </li>
                          );
                        })}
                      </ul>
                    </Card>
                  </div>

                  {/* Recent Scan Ledger */}
                  <div className="lg:col-span-7">
                    <Card
                      code="LEDGER // RECENT EVENTS"
                      title="Recent Security Activity"
                      subtitle="Latest inspections recorded by navigation monitoring or manual popup scans."
                      action={
                        history.length > 0 ? (
                          <button
                            type="button"
                            onClick={() => setActiveTab('history')}
                            className="font-mono text-[11px] font-semibold uppercase tracking-wider text-primary hover:underline"
                          >
                            View Full Log
                          </button>
                        ) : null
                      }
                    >
                      {history.length === 0 ? (
                        <EmptyHistoryState />
                      ) : (
                        <div className="overflow-x-auto">
                          <table className="w-full text-left text-xs">
                            <thead>
                              <tr className="border-b border-outline-variant font-mono text-[10px] uppercase tracking-wider text-outline">
                                <th className="pb-2.5 font-semibold">Website</th>
                                <th className="pb-2.5 font-semibold">Verdict</th>
                                <th className="pb-2.5 font-semibold">Score</th>
                                <th className="pb-2.5 font-semibold">Scanned</th>
                                <th className="pb-2.5 text-right font-semibold">Action</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-outline-variant/80">
                              {history.slice(0, 8).map((entry) => {
                                const verdict = getVerdictMeta(entry.verdict);
                                return (
                                  <tr key={entry.id} className="hover:bg-surface-container">
                                    <td className="max-w-[200px] py-2.5 pr-3">
                                      <p className="truncate font-mono font-semibold text-on-surface">
                                        {entry.hostname || entry.origin}
                                      </p>
                                      <p className="truncate font-mono text-[11px] text-outline">
                                        {entry.url}
                                      </p>
                                    </td>
                                    <td className="py-2.5 pr-3">
                                      <Badge tone={verdict.tone}>{verdict.shortLabel}</Badge>
                                    </td>
                                    <td className="py-2.5 pr-3 font-mono tabular-nums text-on-surface">
                                      {entry.score === null ? '—' : `${entry.score}/100`}
                                    </td>
                                    <td className="py-2.5 pr-3 font-mono text-[11px] text-on-surface-variant">
                                      {formatTimestamp(entry.evaluatedAt)}
                                    </td>
                                    <td className="py-2.5 text-right">
                                      <button
                                        type="button"
                                        onClick={() => inspectEntry(entry)}
                                        className="rounded-sm border border-outline-variant bg-surface-container-high px-2.5 py-1 text-[11px] font-semibold text-on-surface transition-colors hover:border-primary/50 hover:text-primary"
                                      >
                                        Analyze
                                      </button>
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </Card>

                    {downloadAlerts.length > 0 && (
                      <Card
                        code="DOWNLOAD GUARD // ALERTS"
                        title="Flagged Download Events"
                        subtitle="Risky executable or masquerading downloads observed locally."
                        action={
                          <button
                            type="button"
                            onClick={() => void handleClearDownloadAlerts()}
                            className="font-mono text-[11px] font-semibold uppercase tracking-wider text-outline hover:text-on-surface"
                          >
                            Clear Alerts
                          </button>
                        }
                      >
                        <ul className="divide-y divide-outline-variant border border-outline-variant bg-surface-container-lowest">
                          {downloadAlerts.slice(0, 5).map((dl) => {
                            const v = getVerdictMeta(dl.verdict);
                            return (
                              <li
                                key={dl.id}
                                className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
                              >
                                <div className="min-w-0">
                                  <p className="truncate font-mono font-semibold text-on-surface">
                                    {dl.filename}
                                  </p>
                                  <p className="truncate text-[11px] text-on-surface-variant">
                                    {dl.hostname} · {dl.reasons[0]}
                                  </p>
                                </div>
                                <Badge tone={v.tone}>{v.shortLabel}</Badge>
                              </li>
                            );
                          })}
                        </ul>
                      </Card>
                    )}
                  </div>
                </div>
              </div>
            )}

            {activeTab === 'history' && (
              <Card
                code="AUDIT // HISTORY"
                title="Scan History"
                subtitle="All website inspection records stored locally in chrome.storage.local."
                action={
                  history.length > 0 ? (
                    <button
                      type="button"
                      onClick={() => void handleClearHistory()}
                      className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container-high px-3 py-1.5 text-xs font-semibold text-on-surface hover:bg-surface-container-highest"
                    >
                      <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />
                      Clear History
                    </button>
                  ) : null
                }
              >
                <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
                  <div className="relative min-w-[220px] flex-1 sm:max-w-xs">
                    <Search aria-hidden="true" className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-outline" />
                    <input
                      type="search"
                      aria-label="Search scan history by domain or URL"
                      placeholder="Filter by domain or URL…"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      className="w-full rounded-sm border border-outline-variant bg-surface-container-lowest py-1.5 pl-8 pr-3 text-xs text-on-surface placeholder:text-outline"
                    />
                  </div>

                  <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Filter by verdict">
                    {(
                      [
                        ['all', 'All'],
                        ['safe', 'Safe'],
                        ['suspicious', 'Suspicious'],
                        ['malicious', 'Malicious'],
                        ['not_evaluated', 'Not Evaluated'],
                      ] as const
                    ).map(([value, label]) => (
                      <button
                        key={value}
                        type="button"
                        onClick={() => setVerdictFilter(value)}
                        className={`rounded-sm border px-2.5 py-1 font-mono text-[11px] font-semibold transition-colors ${
                          verdictFilter === value
                            ? 'border-primary/50 bg-primary/15 text-primary'
                            : 'border-outline-variant bg-surface-container-lowest text-on-surface-variant hover:text-on-surface'
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                {history.length === 0 ? (
                  <EmptyHistoryState />
                ) : filteredHistory.length === 0 ? (
                  <div className="rounded-sm border border-dashed border-outline-variant bg-surface-container-lowest p-8 text-center text-xs text-on-surface-variant">
                    No scan records match your current search or verdict filter.
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-outline-variant font-mono text-[10px] uppercase tracking-wider text-outline">
                          <th className="pb-2.5 font-semibold">Website / Domain</th>
                          <th className="pb-2.5 font-semibold">Timestamp</th>
                          <th className="pb-2.5 font-semibold">Verdict</th>
                          <th className="pb-2.5 font-semibold">Risk Score</th>
                          <th className="pb-2.5 font-semibold">DOM Telemetry</th>
                          <th className="pb-2.5 text-right font-semibold">Scan Details</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-outline-variant/80">
                        {filteredHistory.map((entry) => {
                          const verdict = getVerdictMeta(entry.verdict);
                          return (
                            <tr key={entry.id} className="hover:bg-surface-container">
                              <td className="max-w-[260px] py-3 pr-3">
                                <p className="truncate font-mono font-semibold text-on-surface">
                                  {entry.hostname || entry.origin}
                                </p>
                                <p className="truncate font-mono text-[11px] text-outline">
                                  {entry.url}
                                </p>
                              </td>
                              <td className="py-3 pr-3 font-mono text-[11px] text-on-surface-variant">
                                {formatTimestamp(entry.evaluatedAt)}
                              </td>
                              <td className="py-3 pr-3">
                                <Badge tone={verdict.tone}>{verdict.label}</Badge>
                              </td>
                              <td className="py-3 pr-3 font-mono tabular-nums text-on-surface">
                                {entry.score === null ? 'Not Evaluated' : `${entry.score} / 100`}
                              </td>
                              <td className="py-3 pr-3 font-mono text-[11px] text-on-surface-variant">
                                {entry.pageSignals
                                  ? `${entry.pageSignals.formCount}F · ${entry.pageSignals.iframeCount}I · ${entry.pageSignals.totalLinkCount}L`
                                  : 'Unavailable'}
                              </td>
                              <td className="py-3 text-right">
                                <button
                                  type="button"
                                  onClick={() => inspectEntry(entry)}
                                  className="rounded-sm border border-outline-variant bg-surface-container-high px-2.5 py-1 text-xs font-semibold text-on-surface hover:border-primary/50 hover:text-primary"
                                >
                                  View Analysis
                                </button>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </Card>
            )}

            {activeTab === 'analysis' && (
              <div className="grid gap-5 lg:grid-cols-12">
                <div className="lg:col-span-4">
                  <Card
                    code="INDEX // SCANS"
                    title="Inspected Websites"
                    subtitle="Select a scan to view full telemetry and evidence."
                  >
                    {history.length === 0 ? (
                      <EmptyHistoryState />
                    ) : (
                      <ul className="max-h-[640px] divide-y divide-outline-variant overflow-y-auto border border-outline-variant bg-surface-container-lowest">
                        {history.map((entry) => {
                          const verdict = getVerdictMeta(entry.verdict);
                          const isSelected = selectedEntry?.id === entry.id;
                          return (
                            <li key={entry.id}>
                              <button
                                type="button"
                                onClick={() => setSelectedEntry(entry)}
                                className={`w-full border-l-2 p-3 text-left transition-colors ${
                                  isSelected
                                    ? 'border-l-primary bg-surface-container-high'
                                    : 'border-l-transparent hover:bg-surface-container'
                                }`}
                              >
                                <div className="flex items-center justify-between gap-2">
                                  <span className="truncate font-mono text-xs font-semibold text-on-surface">
                                    {entry.hostname || entry.origin}
                                  </span>
                                  <Badge tone={verdict.tone}>{verdict.shortLabel}</Badge>
                                </div>
                                <p className="mt-1 truncate font-mono text-[11px] text-outline">
                                  {entry.url}
                                </p>
                                <p className="mt-1 font-mono text-[10px] text-on-surface-variant">
                                  {formatTimestamp(entry.evaluatedAt)}
                                </p>
                              </button>
                            </li>
                          );
                        })}
                      </ul>
                    )}
                  </Card>
                </div>

                <div className="lg:col-span-8">
                  <Card
                    code="FORENSICS // BREAKDOWN"
                    title="Website Security Analysis"
                    subtitle="URL characteristics, domain metadata, DOM structure, threat intelligence, and risk breakdown."
                  >
                    {selectedEntry ? (
                      <WebsiteAnalysisView
                        assessment={selectedEntry}
                        onQuickRule={(list, domain) => void handleQuickRule(list, domain)}
                        onQuickProtectBrand={(domain) => void handleQuickProtectBrand(domain)}
                        onRescan={(url) => void handleRescanSite(url)}
                        onExportReport={(item) => handleExportSiteReport(item)}
                      />
                    ) : (
                      <div className="flex flex-col items-center justify-center py-12 text-center text-xs text-on-surface-variant">
                        <FileSearch aria-hidden="true" className="mb-2 h-7 w-7 text-outline" />
                        <p className="font-headline font-semibold text-on-surface">
                          No Website Selected
                        </p>
                        <p className="mt-1 max-w-sm">
                          Scan a website from the PhishGuard popup or browse an HTTP/HTTPS page with passive monitoring enabled.
                        </p>
                      </div>
                    )}
                  </Card>
                </div>
              </div>
            )}

            {activeTab === 'modules' && (
              <div className="space-y-5">
                <Card
                  code="DETECTION PIPELINE // 6 MODULES"
                  title="Detection Modules & Capability Matrix"
                  subtitle="Transparent operational status across local heuristic, behavioral, and threat intelligence engines."
                >
                  <div className="grid gap-4 md:grid-cols-2">
                    {modules.map((mod, idx) => {
                      const stage = getImplementationStageMeta(mod.implementationStage);
                      const lifecycle = getLifecycleBadge(mod.lifecycle);
                      return (
                        <div
                          key={mod.id}
                          className="flex flex-col justify-between rounded-sm border border-outline-variant bg-surface-container-lowest p-4"
                        >
                          <div>
                            <div className="flex flex-wrap items-start justify-between gap-2 border-b border-outline-variant/80 pb-2.5">
                              <div>
                                <p className="font-mono text-[10px] uppercase tracking-widest text-outline">
                                  MOD-0{idx + 1} // {mod.layer}
                                </p>
                                <h3 className="font-headline text-sm font-semibold text-on-surface">
                                  {mod.name}
                                </h3>
                              </div>
                              <div className="flex flex-wrap gap-1.5">
                                <Badge tone={stage.tone}>{stage.label}</Badge>
                                <Badge tone={lifecycle.tone}>{lifecycle.label}</Badge>
                              </div>
                            </div>

                            <p className="mt-2.5 text-xs leading-relaxed text-on-surface-variant">
                              {mod.description}
                            </p>

                            {mod.implementedCapabilities &&
                              mod.implementedCapabilities.length > 0 && (
                                <div className="mt-3">
                                  <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-primary">
                                    Active Capabilities
                                  </p>
                                  <ul className="mt-1 space-y-1 text-xs text-on-surface-variant">
                                    {mod.implementedCapabilities.map((item) => (
                                      <li key={item} className="flex items-start gap-1.5">
                                        <CheckCircle2 aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0 text-primary" />
                                        <span>{item}</span>
                                      </li>
                                    ))}
                                  </ul>
                                </div>
                              )}

                            {mod.pendingCapabilities &&
                              mod.pendingCapabilities.length > 0 && (
                                <div className="mt-3">
                                  <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-outline">
                                    Scope & Platform Notes
                                  </p>
                                  <ul className="mt-1 list-disc space-y-0.5 pl-4 text-xs text-outline">
                                    {mod.pendingCapabilities.map((item) => (
                                      <li key={item}>{item}</li>
                                    ))}
                                  </ul>
                                </div>
                              )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </Card>

                <ThreatIntelPanel
                  providers={providers}
                  settings={settings}
                  refreshing={refreshingFeeds}
                  onRefreshAll={() => void handleRefreshFeeds()}
                  onRefreshProvider={(providerId) => void handleRefreshFeeds(providerId)}
                  onClearCaches={(providerId) => void handleClearThreatCaches(providerId)}
                />
              </div>
            )}

            {activeTab === 'settings' && (
              <SettingsPanel
                settings={settings}
                rules={rules}
                history={history}
                threatProviders={providers}
                dismissedWarnings={dismissedWarnings}
                customBrands={customBrands}
                urlhausKeyConfigured={urlhausKeyConfigured}
                onSettingsChange={setSettings}
                onRulesChange={setRules}
                onHistoryChange={setHistory}
                onProvidersChange={setProviders}
                onDismissedChange={setDismissedWarnings}
                onCustomBrandsChange={setCustomBrands}
                onDataCleared={() => void loadDashboard()}
              />
            )}
          </div>
        </main>
      </div>

      <TransparencyAuditModal
        open={auditModalOpen}
        onClose={() => setAuditModalOpen(false)}
        settings={settings}
      />
    </div>
  );
}

function matchesVerdictFilter(verdict: RiskVerdict, filter: VerdictFilter): boolean {
  if (filter === 'all') {
    return true;
  }
  if (filter === 'safe') {
    return verdict === 'low';
  }
  if (filter === 'suspicious') {
    return verdict === 'moderate' || verdict === 'elevated';
  }
  if (filter === 'malicious') {
    return verdict === 'high';
  }
  return verdict === 'not_evaluated';
}

function EmptyHistoryState() {
  return (
    <div className="rounded-sm border border-dashed border-outline-variant bg-surface-container-lowest p-8 text-center text-xs text-on-surface-variant">
      <p className="font-headline font-semibold text-on-surface">No Websites Inspected Yet</p>
      <p className="mt-1">
        Visit any HTTP or HTTPS webpage or click &ldquo;Scan Website&rdquo; in the PhishGuard popup to record your first local security report.
      </p>
    </div>
  );
}

interface NavTabButtonProps {
  tabId: string;
  panelId: string;
  refCallback: (el: HTMLButtonElement | null) => void;
  active: boolean;
  onClick: () => void;
  onKeyDown: (event: KeyboardEvent<HTMLButtonElement>) => void;
  icon: ReactNode;
  label: string;
}

function NavTabButton({
  tabId,
  panelId,
  refCallback,
  active,
  onClick,
  onKeyDown,
  icon,
  label,
}: NavTabButtonProps) {
  return (
    <button
      ref={refCallback}
      id={tabId}
      role="tab"
      type="button"
      aria-selected={active}
      aria-controls={panelId}
      tabIndex={active ? 0 : -1}
      onClick={onClick}
      onKeyDown={onKeyDown}
      className={`inline-flex shrink-0 items-center gap-2.5 rounded-sm border px-3 py-2 text-left text-xs font-semibold transition-colors ${
        active
          ? 'border-primary/45 bg-surface-container-high text-primary'
          : 'border-transparent text-on-surface-variant hover:bg-surface-container-low hover:text-on-surface'
      }`}
    >
      {icon}
      <span className="truncate">{label}</span>
    </button>
  );
}

interface KpiCardProps {
  label: string;
  value: string;
  detail: string;
  icon: ReactNode;
}

function KpiCard({ label, value, detail, icon }: KpiCardProps) {
  return (
    <div className="p-4">
      <div className="flex items-center justify-between gap-2">
        <p className="font-mono text-[10px] font-semibold uppercase tracking-widest text-outline">
          {label}
        </p>
        {icon}
      </div>
      <p className="mt-2 font-headline text-2xl font-bold tabular-nums text-on-surface">
        {value}
      </p>
      <p className="mt-1 font-mono text-[11px] text-on-surface-variant">{detail}</p>
    </div>
  );
}
