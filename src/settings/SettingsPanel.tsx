import { useState, type ChangeEvent } from 'react';
import {
  AlertTriangle,
  Bell,
  Database,
  Download,
  FileSpreadsheet,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
} from 'lucide-react';
import { Badge } from '@/components/Badge';
import { Card } from '@/components/Card';
import { getHealthBadgeMeta } from '@/components/ThreatIntelPanel';
import { formatTimestamp } from '@/components/verdictMeta';
import {
  previewAuditLogImport,
  serializeAuditLogCsv,
  serializeAuditLogJson,
  type AuditLogImportPreview,
} from '@/portability/auditLogPortability';
import {
  previewRulesImport,
  serializeRulesExport,
  type RulesExportType,
  type RulesImportPreview,
} from '@/portability/rulesPortability';
import { t } from '@/shared/i18n';
import { sendRuntimeMessage } from '@/shared/messages';
import type {
  CustomBrandEntry,
  DismissedWarningEntry,
  ExtensionSettings,
  ScanHistoryEntry,
  ThreatProviderStatus,
  UserRuleLists,
} from '@/shared/types';
import { CustomBrandsSection } from './CustomBrandsSection';

interface SettingsPanelProps {
  settings: ExtensionSettings;
  rules: UserRuleLists;
  history?: ScanHistoryEntry[];
  threatProviders?: ThreatProviderStatus[];
  dismissedWarnings?: DismissedWarningEntry[];
  customBrands?: CustomBrandEntry[];
  urlhausKeyConfigured?: boolean;
  onSettingsChange: (next: ExtensionSettings) => void;
  onRulesChange: (next: UserRuleLists) => void;
  onHistoryChange?: (next: ScanHistoryEntry[]) => void;
  onProvidersChange?: (next: ThreatProviderStatus[]) => void;
  onDismissedChange?: (next: DismissedWarningEntry[]) => void;
  onCustomBrandsChange?: (next: CustomBrandEntry[]) => void;
  onDataCleared: () => void;
}

type BooleanSettingKey = {
  [K in keyof ExtensionSettings]-?: NonNullable<ExtensionSettings[K]> extends boolean
    ? K
    : never;
}[keyof ExtensionSettings];

async function requestProviderHostPermissions(origins: string[]): Promise<boolean> {
  if (
    typeof chrome === 'undefined' ||
    !chrome.permissions?.request ||
    origins.length === 0
  ) {
    return true;
  }
  try {
    if (chrome.permissions.contains) {
      const alreadyGranted = await chrome.permissions.contains({ origins });
      if (alreadyGranted) {
        return true;
      }
    }
    return await Promise.race([
      chrome.permissions.request({ origins }),
      new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 30_000)),
    ]);
  } catch {
    return false;
  }
}

function downloadTextFile(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function SettingsPanel({
  settings,
  rules,
  history = [],
  threatProviders = [],
  dismissedWarnings = [],
  customBrands = [],
  urlhausKeyConfigured = false,
  onSettingsChange,
  onRulesChange,
  onHistoryChange,
  onProvidersChange,
  onDismissedChange,
  onCustomBrandsChange,
  onDataCleared,
}: SettingsPanelProps) {
  const [allowInput, setAllowInput] = useState('');
  const [blockInput, setBlockInput] = useState('');
  const [urlhausKeyInput, setUrlhausKeyInput] = useState('');
  const [refreshingFeeds, setRefreshingFeeds] = useState(false);

  const [rulesImportText, setRulesImportText] = useState('');
  const [rulesImportMode, setRulesImportMode] = useState<'merge' | 'replace'>('merge');
  const [rulesExpectedType, setRulesExpectedType] =
    useState<RulesExportType>('combined');
  const [confirmReplaceRules, setConfirmReplaceRules] = useState(false);
  const [rulesPreview, setRulesPreview] = useState<RulesImportPreview | null>(null);

  const [confirmAuditExportWarning, setConfirmAuditExportWarning] = useState(false);
  const [auditImportText, setAuditImportText] = useState('');
  const [auditPreview, setAuditPreview] = useState<AuditLogImportPreview | null>(null);

  const [confirmClearDismissed, setConfirmClearDismissed] = useState(false);

  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  async function toggleSetting(key: BooleanSettingKey) {
    setErrorMessage(null);
    const nextValue = !settings[key];

    if (
      (key === 'externalThreatIntelOptIn' || key === 'scheduledRefreshEnabled') &&
      nextValue
    ) {
      const requestedOrigins: string[] = [];
      if (settings.enabledThreatProviders?.openphish) {
        requestedOrigins.push('https://openphish.com/*');
      }
      if (settings.enabledThreatProviders?.urlhaus) {
        requestedOrigins.push('https://urlhaus-api.abuse.ch/*');
      }
      await requestProviderHostPermissions(requestedOrigins);
    }

    if (key === 'dohEnrichmentEnabled' && nextValue) {
      await requestProviderHostPermissions(['https://cloudflare-dns.com/*']);
    }

    if (
      key === 'downloadGuardEnabled' &&
      nextValue &&
      typeof chrome !== 'undefined' &&
      chrome.permissions?.request
    ) {
      try {
        const already = chrome.permissions.contains
          ? await chrome.permissions.contains({ permissions: ['downloads'] })
          : false;
        if (!already) {
          await Promise.race([
            chrome.permissions.request({ permissions: ['downloads'] }),
            new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 30_000)),
          ]);
        }
      } catch {
        // Proceed gracefully even if optional permission is unavailable
      }
    }

    const response = await sendRuntimeMessage({
      type: 'UPDATE_SETTINGS',
      payload: { patch: { [key]: nextValue } },
    });
    if (response.ok) {
      onSettingsChange(response.settings);
      setStatusMessage('Settings saved to local storage.');
      onDataCleared();
    }
  }

  async function toggleProvider(providerKey: 'openphish' | 'urlhaus') {
    setErrorMessage(null);
    const nextEnabled = !(settings.enabledThreatProviders?.[providerKey] ?? false);
    if (nextEnabled && settings.externalThreatIntelOptIn) {
      const origin =
        providerKey === 'openphish'
          ? 'https://openphish.com/*'
          : 'https://urlhaus-api.abuse.ch/*';
      await requestProviderHostPermissions([origin]);
    }

    const response = await sendRuntimeMessage({
      type: 'UPDATE_SETTINGS',
      payload: {
        patch: {
          enabledThreatProviders: {
            ...settings.enabledThreatProviders,
            [providerKey]: nextEnabled,
          },
        },
      },
    });
    if (response.ok) {
      onSettingsChange(response.settings);
      setStatusMessage('Threat intelligence provider preference updated.');
      onDataCleared();
    }
  }

  async function handleSaveUrlhausKey() {
    setErrorMessage(null);
    const response = await sendRuntimeMessage({
      type: 'SET_URLHAUS_AUTH_KEY',
      payload: { authKey: urlhausKeyInput },
    });
    if (response.ok) {
      setUrlhausKeyInput('');
      onProvidersChange?.(response.threatProviders);
      setStatusMessage(
        response.configured
          ? 'URLhaus Auth-Key saved securely in local storage.'
          : 'URLhaus Auth-Key removed.',
      );
      onDataCleared();
    }
  }

  async function handleClearUrlhausKey() {
    setErrorMessage(null);
    const response = await sendRuntimeMessage({
      type: 'SET_URLHAUS_AUTH_KEY',
      payload: { authKey: '' },
    });
    if (response.ok) {
      onProvidersChange?.(response.threatProviders);
      setStatusMessage('URLhaus Auth-Key cleared.');
      onDataCleared();
    }
  }

  async function handleRefreshFeeds() {
    setErrorMessage(null);
    setRefreshingFeeds(true);
    try {
      const origins: string[] = [];
      if (settings.enabledThreatProviders?.openphish) {
        origins.push('https://openphish.com/*');
      }
      if (settings.enabledThreatProviders?.urlhaus) {
        origins.push('https://urlhaus-api.abuse.ch/*');
      }
      if (settings.externalThreatIntelOptIn && origins.length > 0) {
        await requestProviderHostPermissions(origins);
      }

      const response = await sendRuntimeMessage({ type: 'REFRESH_THREAT_FEEDS' });
      onProvidersChange?.(response.threatProviders);
      setStatusMessage('Threat intelligence feed refresh completed.');
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : 'Unable to refresh threat feeds.',
      );
    } finally {
      setRefreshingFeeds(false);
    }
  }

  async function handleClearThreatCache() {
    setErrorMessage(null);
    const response = await sendRuntimeMessage({ type: 'CLEAR_THREAT_CACHE' });
    if (response.ok) {
      onProvidersChange?.(response.threatProviders);
      setStatusMessage('Cached threat intelligence data cleared.');
    }
  }

  async function updateHistoryLimit(limit: number) {
    setErrorMessage(null);
    const response = await sendRuntimeMessage({
      type: 'UPDATE_SETTINGS',
      payload: { patch: { maxHistoryEntries: limit } },
    });
    if (response.ok) {
      onSettingsChange(response.settings);
      setStatusMessage('Scan history retention limit updated.');
    }
  }

  async function handleAddRule(list: 'allowlist' | 'blocklist') {
    setErrorMessage(null);
    setStatusMessage(null);
    const domain = list === 'allowlist' ? allowInput : blockInput;
    const response = await sendRuntimeMessage({
      type: 'UPDATE_USER_RULES',
      payload: { action: 'add', list, domain },
    });

    if (!response.ok) {
      setErrorMessage(response.error ?? 'Could not add domain rule.');
      return;
    }

    onRulesChange(response.rules);
    if (list === 'allowlist') {
      setAllowInput('');
    } else {
      setBlockInput('');
    }
    setStatusMessage(`Domain added to ${list}.`);
  }

  async function handleRemoveRule(list: 'allowlist' | 'blocklist', domain: string) {
    setErrorMessage(null);
    const response = await sendRuntimeMessage({
      type: 'UPDATE_USER_RULES',
      payload: { action: 'remove', list, domain },
    });
    if (response.ok) {
      onRulesChange(response.rules);
      setStatusMessage(`Domain removed from ${list}.`);
    }
  }

  function handleExportRules(exportType: RulesExportType) {
    const content = serializeRulesExport(rules, exportType);
    const filename = `phishguard-rules-${exportType}.json`;
    downloadTextFile(filename, content, 'application/json');
    setStatusMessage(`Exported ${exportType} rules (${filename}).`);
  }

  async function handleRulesFileUpload(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) {
      return;
    }
    const text = await file.text();
    setRulesImportText(text);
    setRulesPreview(
      previewRulesImport(text, rules, {
        expectedType: rulesExpectedType,
        mode: rulesImportMode,
      }),
    );
  }

  function handlePreviewRulesImport() {
    setErrorMessage(null);
    setRulesPreview(
      previewRulesImport(rulesImportText, rules, {
        expectedType: rulesExpectedType,
        mode: rulesImportMode,
      }),
    );
  }

  async function handleApplyRulesImport() {
    if (!rulesPreview || !rulesPreview.valid) {
      return;
    }
    if (rulesImportMode === 'replace' && !confirmReplaceRules) {
      setErrorMessage('Please confirm replacing all existing rules first.');
      return;
    }
    setErrorMessage(null);
    const response = await sendRuntimeMessage({
      type: 'REPLACE_USER_RULES',
      payload: { rules: rulesPreview.parsedRules, mode: rulesImportMode },
    });
    if (response.ok) {
      onRulesChange(response.rules);
      setRulesPreview(null);
      setRulesImportText('');
      setConfirmReplaceRules(false);
      setStatusMessage(
        `Applied rules import (${rulesImportMode} mode, ${response.addedCount} rule(s) updated).`,
      );
    }
  }

  function handleExportAuditJson() {
    const content = serializeAuditLogJson(history, settings);
    downloadTextFile('phishguard-audit-log.json', content, 'application/json');
    setStatusMessage('Exported sanitized scan audit log (JSON).');
  }

  function handleExportAuditCsv() {
    const content = serializeAuditLogCsv(history, settings);
    downloadTextFile('phishguard-audit-log.csv', content, 'text/csv;charset=utf-8');
    setStatusMessage('Exported sanitized scan audit log (CSV).');
  }

  async function handleAuditFileUpload(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) {
      return;
    }
    const text = await file.text();
    setAuditImportText(text);
    setAuditPreview(previewAuditLogImport(text, history));
  }

  function handlePreviewAuditImport() {
    setErrorMessage(null);
    setAuditPreview(previewAuditLogImport(auditImportText, history));
  }

  async function handleApplyAuditImport() {
    if (!auditPreview || !auditPreview.valid || auditPreview.recordsToImport.length === 0) {
      return;
    }
    const response = await sendRuntimeMessage({
      type: 'IMPORT_AUDIT_LOG',
      payload: { records: auditPreview.recordsToImport },
    });
    if (response.ok) {
      onHistoryChange?.(response.history);
      setAuditPreview(null);
      setAuditImportText('');
      setStatusMessage(
        `Imported ${response.importedCount} historical record(s) (${response.skippedDuplicateCount} duplicate(s) skipped).`,
      );
      onDataCleared();
    }
  }

  async function handleRestoreWarning(origin: string) {
    const response = await sendRuntimeMessage({
      type: 'RESTORE_WARNING_ORIGIN',
      payload: { origin },
    });
    if (response.ok) {
      onDismissedChange?.(response.dismissedWarnings);
      setStatusMessage(`Restored active security warnings for ${origin}.`);
    }
  }

  async function handleClearAllDismissed() {
    if (!confirmClearDismissed) {
      return;
    }
    const response = await sendRuntimeMessage({ type: 'CLEAR_DISMISSED_WARNINGS' });
    if (response.ok) {
      onDismissedChange?.(response.dismissedWarnings);
      setConfirmClearDismissed(false);
      setStatusMessage('Cleared all dismissed warning origins.');
    }
  }

  async function handleClearHistory() {
    await sendRuntimeMessage({ type: 'CLEAR_HISTORY' });
    setStatusMessage('Local scan history cleared.');
    onDataCleared();
  }

  async function handleResetAll() {
    await sendRuntimeMessage({ type: 'CLEAR_ALL_DATA' });
    setStatusMessage('All local settings, rules, and scan history reset.');
    onDataCleared();
  }

  return (
    <div className="space-y-5">
      <div aria-live="polite" className="space-y-2">
        {statusMessage && (
          <div
            role="status"
            className="rounded-sm border border-primary/40 bg-primary/15 px-4 py-2.5 text-xs text-on-primary-container"
          >
            {statusMessage}
          </div>
        )}
        {errorMessage && (
          <div
            role="alert"
            className="rounded-sm border border-error/50 bg-error-container/50 px-4 py-2.5 text-xs text-on-error-container"
          >
            {errorMessage}
          </div>
        )}
      </div>

      {/* 01 // PROTECTION & PRIVACY */}
      <div className="grid gap-5 lg:grid-cols-2">
        <Card
          code="01 // GENERAL PROTECTION"
          title="Protection Preferences"
          subtitle="Control passive navigation monitoring and structural page observation."
          action={<Shield aria-hidden="true" className="h-4 w-4 text-primary" />}
        >
          <div className="divide-y divide-outline-variant">
            <SettingToggleRow
              id="toggle-nav-monitoring"
              label="Passive navigation monitoring"
              description="Observe top-level HTTP/HTTPS page navigations via chrome.webNavigation."
              checked={settings.navigationMonitoringEnabled}
              onToggle={() => void toggleSetting('navigationMonitoringEnabled')}
            />
            <SettingToggleRow
              id="toggle-auto-scan"
              label="Auto-scan on page load"
              description="Run inspection pipeline automatically when a webpage finishes loading."
              checked={settings.autoScanOnNavigation}
              onToggle={() => void toggleSetting('autoScanOnNavigation')}
            />
            <SettingToggleRow
              id="toggle-content-inspection"
              label="Structural DOM observation"
              description="Count forms, iframes, and password-field presence without reading input values."
              checked={settings.contentInspectionEnabled}
              onToggle={() => void toggleSetting('contentInspectionEnabled')}
            />
            <SettingToggleRow
              id="toggle-outbound-link-guard"
              label="Pre-click outbound link guard"
              description="Pre-checks suspicious cross-origin links (punycode, IP hosts, insecure logins) before leaving the page."
              checked={settings.outboundLinkGuardEnabled !== false}
              onToggle={() => void toggleSetting('outboundLinkGuardEnabled')}
            />
            <SettingToggleRow
              id="toggle-strict-submit-guard"
              label="Strict password submit confirmation"
              description="Asks for explicit confirmation in the Shadow DOM banner before submitting passwords on High Risk sites."
              checked={Boolean(settings.strictSubmitGuardEnabled)}
              onToggle={() => void toggleSetting('strictSubmitGuardEnabled')}
            />
            <SettingToggleRow
              id="toggle-download-guard"
              label="Download risk guard (opt-in)"
              description="Inspects downloaded filenames and origin URLs for masquerading executables (.pdf.exe) or risky HTTP installers."
              checked={Boolean(settings.downloadGuardEnabled)}
              onToggle={() => void toggleSetting('downloadGuardEnabled')}
            />
          </div>
        </Card>

        <Card
          code="02 // PRIVACY & SANITIZATION"
          title="Privacy & URL Sanitization"
          subtitle="Minimize stored URL data in chrome.storage.local."
          action={<Lock aria-hidden="true" className="h-4 w-4 text-primary" />}
        >
          <div className="divide-y divide-outline-variant">
            <SettingToggleRow
              id="toggle-strip-query"
              label="Strip URL query parameters"
              description="Recommended. Removes ?query=params, fragments, and URL credentials before storage."
              checked={settings.stripQueryParams}
              onToggle={() => void toggleSetting('stripQueryParams')}
            />
            <SettingToggleRow
              id="toggle-anonymize-url"
              label="Store origin only in scan history"
              description="Truncate URL paths in saved history so only scheme + hostname are retained."
              checked={settings.anonymizeLocalHistoryUrl}
              onToggle={() => void toggleSetting('anonymizeLocalHistoryUrl')}
            />
            <SettingToggleRow
              id="toggle-rdap-enrichment"
              label="Enable opt-in RDAP domain age lookup"
              description="Queries rdap.org using only the registrable domain (never paths or queries)."
              checked={settings.rdapEnrichmentEnabled}
              onToggle={() => void toggleSetting('rdapEnrichmentEnabled')}
            />
            <SettingToggleRow
              id="toggle-doh-enrichment"
              label="Enable opt-in DNS-over-HTTPS (DoH) lookup"
              description="Queries cloudflare-dns.com using only the hostname (never paths or queries) for A and MX records."
              checked={Boolean(settings.dohEnrichmentEnabled)}
              onToggle={() => void toggleSetting('dohEnrichmentEnabled')}
            />
          </div>
        </Card>

        {/* 03 // EXTERNAL THREAT INTELLIGENCE */}
        <Card
          code="03 // THREAT INTELLIGENCE"
          title="External Threat Intelligence"
          subtitle="Disabled by default. Opt in to download public feeds for local matching."
          action={<Database aria-hidden="true" className="h-4 w-4 text-primary" />}
        >
          <div className="divide-y divide-outline-variant">
            <SettingToggleRow
              id="toggle-local-rules"
              label="Enable local allowlist / blocklist matching"
              description="Evaluate visited hostnames against your locally managed domain rule lists."
              checked={settings.localRulesEnabled}
              onToggle={() => void toggleSetting('localRulesEnabled')}
            />
            <SettingToggleRow
              id="toggle-external-intel"
              label="Enable external threat intelligence (opt-in)"
              description="Allows downloading OpenPhish (non-commercial) and optional URLhaus feeds into local cache."
              checked={settings.externalThreatIntelOptIn}
              onToggle={() => void toggleSetting('externalThreatIntelOptIn')}
            />
            <SettingToggleRow
              id="toggle-scheduled-refresh"
              label={t('scheduledRefreshTitle')}
              description="Periodically refresh enabled external feeds via chrome.alarms (OpenPhish every 12h, URLhaus every 15m). Requires external threat intel opt-in."
              checked={settings.scheduledRefreshEnabled}
              onToggle={() => void toggleSetting('scheduledRefreshEnabled')}
            />
            <SettingToggleRow
              id="toggle-provider-openphish"
              label="OpenPhish Community Feed"
              description="Downloads openphish.com/feed.txt locally (12h cadence). Zero browsed URLs sent."
              checked={settings.enabledThreatProviders?.openphish ?? true}
              onToggle={() => void toggleProvider('openphish')}
            />
            <SettingToggleRow
              id="toggle-provider-urlhaus"
              label="abuse.ch URLhaus Feed"
              description="Requires a free user Auth-Key from auth.abuse.ch (5m minimum polling, fair-use)."
              checked={settings.enabledThreatProviders?.urlhaus ?? false}
              onToggle={() => void toggleProvider('urlhaus')}
            />
          </div>

          <div className="mt-3 rounded-sm border border-outline-variant bg-surface-container-lowest p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-on-surface">
                <KeyRound aria-hidden="true" className="h-3.5 w-3.5 text-primary" />
                URLhaus Auth-Key
              </span>
              <Badge tone={urlhausKeyConfigured ? 'success' : 'neutral'}>
                {urlhausKeyConfigured ? 'Configured' : 'Not Configured'}
              </Badge>
            </div>
            <div className="mt-2 flex gap-2">
              <input
                type="password"
                aria-label="URLhaus Auth-Key"
                placeholder="Paste abuse.ch Auth-Key (stored locally only)"
                value={urlhausKeyInput}
                onChange={(e) => setUrlhausKeyInput(e.target.value)}
                className="min-w-0 flex-1 rounded-sm border border-outline-variant bg-surface-container-low px-2.5 py-1.5 font-mono text-xs text-on-surface placeholder:text-outline"
              />
              <button
                type="button"
                onClick={() => void handleSaveUrlhausKey()}
                className="rounded bg-primary px-3 py-1.5 text-xs font-semibold text-[#04140D] hover:bg-[#34D399]"
              >
                Save Key
              </button>
              {urlhausKeyConfigured && (
                <button
                  type="button"
                  onClick={() => void handleClearUrlhausKey()}
                  className="rounded border border-outline-variant bg-surface-container-high px-2.5 py-1.5 text-xs text-on-surface-variant hover:text-on-surface"
                >
                  Clear
                </button>
              )}
            </div>
          </div>

          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-outline-variant pt-3">
            <div className="flex gap-2">
              <button
                type="button"
                disabled={refreshingFeeds || !settings.externalThreatIntelOptIn}
                onClick={() => void handleRefreshFeeds()}
                className="inline-flex items-center gap-1.5 rounded bg-primary px-3 py-1.5 text-xs font-semibold text-[#04140D] hover:bg-[#34D399] disabled:cursor-not-allowed disabled:opacity-50"
              >
                <RefreshCw
                  aria-hidden="true"
                  className={`h-3.5 w-3.5 ${refreshingFeeds ? 'animate-spin' : ''}`}
                />
                {refreshingFeeds ? 'Refreshing…' : 'Refresh Feeds'}
              </button>
              <button
                type="button"
                onClick={() => void handleClearThreatCache()}
                className="rounded border border-outline-variant bg-surface-container-high px-3 py-1.5 text-xs font-semibold text-on-surface hover:bg-surface-container-highest"
              >
                Clear Cached Intel
              </button>
            </div>
          </div>

          {threatProviders.length > 0 && (
            <ul className="mt-3 divide-y divide-outline-variant border border-outline-variant bg-surface-container-lowest">
              {threatProviders
                .filter((p) => p.id !== 'local-user-rules')
                .map((p) => {
                  const health = getHealthBadgeMeta(p.healthState);
                  return (
                    <li
                      key={p.id}
                      className="flex items-center justify-between px-2.5 py-2 text-[11px]"
                    >
                      <div>
                        <span className="font-semibold text-on-surface">{p.name}</span>
                        <span className="ml-2 font-mono text-outline">
                          {p.cachedIndicatorCount ?? 0} cached ·{' '}
                          {p.lastSuccessfulUpdate
                            ? `Updated ${formatTimestamp(p.lastSuccessfulUpdate)}`
                            : 'Not yet downloaded'}
                          {p.nextScheduledRefresh
                            ? ` · Next: ${formatTimestamp(p.nextScheduledRefresh)}`
                            : settings.scheduledRefreshEnabled && settings.externalThreatIntelOptIn
                              ? ' · Schedule unavailable'
                              : ''}
                        </span>
                      </div>
                      <Badge tone={health.tone}>{health.label}</Badge>
                    </li>
                  );
                })}
            </ul>
          )}

          <p className="mt-3 text-[11px] leading-relaxed text-on-surface-variant">
            <strong className="text-on-surface">External Data Disclosure:</strong>{' '}
            OpenPhish downloads only a public feed file—never your browsing URLs. URLhaus recent feed downloads only public entries using your Auth-Key; RDAP sends only the registrable domain when opted in.
          </p>
        </Card>

        <Card
          code="04 // NOTIFICATIONS"
          title="Notification Preferences"
          subtitle="Choose how PhishGuard surfaces risk states in the browser."
          action={<Bell aria-hidden="true" className="h-4 w-4 text-primary" />}
        >
          <div className="divide-y divide-outline-variant">
            <SettingToggleRow
              id="toggle-badge-verdict"
              label="Toolbar icon verdict badge"
              description="Display a compact status indicator on the extension toolbar icon for evaluated sites."
              checked={settings.showBadgeVerdict}
              onToggle={() => void toggleSetting('showBadgeVerdict')}
            />
            <SettingToggleRow
              id="toggle-high-risk-alerts"
              label="High-risk warning alerts"
              description="Display isolated in-page warning banner and deduplicated browser notifications."
              checked={settings.highRiskAlertsEnabled}
              onToggle={() => void toggleSetting('highRiskAlertsEnabled')}
            />
          </div>
        </Card>
      </div>

      {/* 05 // ALLOWLIST & BLOCKLIST MANAGEMENT */}
      <div className="grid gap-5 md:grid-cols-2">
        <Card
          code="RULES // ALLOWLIST"
          title="Allowlist Management"
          subtitle="Domains explicitly trusted by you locally."
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleAddRule('allowlist');
            }}
            className="flex gap-2"
          >
            <input
              type="text"
              aria-label="Add domain to allowlist"
              placeholder="e.g. github.com"
              value={allowInput}
              onChange={(e) => setAllowInput(e.target.value)}
              className="min-w-0 flex-1 rounded-sm border border-outline-variant bg-surface-container-lowest px-3 py-1.5 font-mono text-xs text-on-surface placeholder:text-outline"
            />
            <button
              type="submit"
              className="inline-flex items-center gap-1 rounded bg-primary px-3 py-1.5 text-xs font-semibold text-[#04140D] hover:bg-[#34D399]"
            >
              <Plus aria-hidden="true" className="h-3.5 w-3.5" />
              Add
            </button>
          </form>

          <ul className="mt-3 divide-y divide-outline-variant border border-outline-variant bg-surface-container-lowest">
            {rules.allowlist.length === 0 ? (
              <li className="px-3 py-2.5 text-xs text-outline">No allowlisted domains yet.</li>
            ) : (
              rules.allowlist.map((domain) => (
                <li
                  key={domain}
                  className="flex items-center justify-between px-3 py-2 text-xs"
                >
                  <span className="flex items-center gap-1.5 font-mono text-primary">
                    <ShieldCheck aria-hidden="true" className="h-3.5 w-3.5" />
                    {domain}
                  </span>
                  <button
                    type="button"
                    aria-label={`Remove ${domain} from allowlist`}
                    onClick={() => void handleRemoveRule('allowlist', domain)}
                    className="text-outline hover:text-error"
                  >
                    <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />
                  </button>
                </li>
              ))
            )}
          </ul>
        </Card>

        <Card
          code="RULES // BLOCKLIST"
          title="Blocklist Management"
          subtitle="Domains explicitly flagged as high risk by you."
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleAddRule('blocklist');
            }}
            className="flex gap-2"
          >
            <input
              type="text"
              aria-label="Add domain to blocklist"
              placeholder="e.g. suspicious.example"
              value={blockInput}
              onChange={(e) => setBlockInput(e.target.value)}
              className="min-w-0 flex-1 rounded-sm border border-outline-variant bg-surface-container-lowest px-3 py-1.5 font-mono text-xs text-on-surface placeholder:text-outline"
            />
            <button
              type="submit"
              className="inline-flex items-center gap-1 rounded bg-error px-3 py-1.5 text-xs font-semibold text-on-error hover:bg-error-container hover:text-on-error-container"
            >
              <Plus aria-hidden="true" className="h-3.5 w-3.5" />
              Add
            </button>
          </form>

          <ul className="mt-3 divide-y divide-outline-variant border border-outline-variant bg-surface-container-lowest">
            {rules.blocklist.length === 0 ? (
              <li className="px-3 py-2.5 text-xs text-outline">No blocklisted domains yet.</li>
            ) : (
              rules.blocklist.map((domain) => (
                <li
                  key={domain}
                  className="flex items-center justify-between px-3 py-2 text-xs"
                >
                  <span className="flex items-center gap-1.5 font-mono text-error">
                    <ShieldAlert aria-hidden="true" className="h-3.5 w-3.5" />
                    {domain}
                  </span>
                  <button
                    type="button"
                    aria-label={`Remove ${domain} from blocklist`}
                    onClick={() => void handleRemoveRule('blocklist', domain)}
                    className="text-outline hover:text-error"
                  >
                    <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />
                  </button>
                </li>
              ))
            )}
          </ul>
        </Card>
      </div>

      {/* Rules Export / Import */}
      <Card
        code="PORTABILITY // POLICY BACKUP"
        title="Allowlist & Blocklist Export / Import"
        subtitle="Versioned JSON backup (schemaVersion: 1). Imports are validated and previewed before applying."
      >
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => handleExportRules('allowlist')}
            className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container-high px-3 py-1.5 text-xs font-semibold text-on-surface hover:bg-surface-container-highest"
          >
            <Download aria-hidden="true" className="h-3.5 w-3.5" />
            Export Allowlist JSON
          </button>
          <button
            type="button"
            onClick={() => handleExportRules('blocklist')}
            className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container-high px-3 py-1.5 text-xs font-semibold text-on-surface hover:bg-surface-container-highest"
          >
            <Download aria-hidden="true" className="h-3.5 w-3.5" />
            Export Blocklist JSON
          </button>
          <button
            type="button"
            onClick={() => handleExportRules('combined')}
            className="inline-flex items-center gap-1.5 rounded border border-primary/40 bg-primary/15 px-3 py-1.5 text-xs font-semibold text-primary hover:bg-primary/25"
          >
            <Download aria-hidden="true" className="h-3.5 w-3.5" />
            Export Combined Rules
          </button>
        </div>

        <div className="mt-4 space-y-3 border-t border-outline-variant pt-4">
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded border border-outline-variant bg-surface-container-high px-3 py-1.5 font-semibold text-on-surface hover:bg-surface-container-highest">
              <Upload aria-hidden="true" className="h-3.5 w-3.5" />
              <span>Upload Rules JSON</span>
              <input
                type="file"
                accept=".json,application/json"
                aria-label="Upload rules JSON file"
                onChange={(e) => void handleRulesFileUpload(e)}
                className="sr-only"
              />
            </label>

            <select
              aria-label="Expected rule import type"
              value={rulesExpectedType}
              onChange={(e) => setRulesExpectedType(e.target.value as RulesExportType)}
              className="rounded-sm border border-outline-variant bg-surface-container-lowest px-2.5 py-1.5 text-xs text-on-surface"
            >
              <option value="combined">Combined Rules</option>
              <option value="allowlist">Allowlist Only</option>
              <option value="blocklist">Blocklist Only</option>
            </select>

            <select
              aria-label="Rule import mode"
              value={rulesImportMode}
              onChange={(e) => {
                setRulesImportMode(e.target.value as 'merge' | 'replace');
                setConfirmReplaceRules(false);
              }}
              className="rounded-sm border border-outline-variant bg-surface-container-lowest px-2.5 py-1.5 text-xs text-on-surface"
            >
              <option value="merge">Merge with existing rules (Recommended)</option>
              <option value="replace">Replace existing rules</option>
            </select>
          </div>

          <textarea
            aria-label="Paste rules JSON for import preview"
            rows={3}
            placeholder='Paste exported rules JSON ({"schemaVersion": 1, "rules": [...]})'
            value={rulesImportText}
            onChange={(e) => setRulesImportText(e.target.value)}
            className="w-full rounded-sm border border-outline-variant bg-surface-container-lowest p-2.5 font-mono text-[11px] text-on-surface placeholder:text-outline"
          />

          <button
            type="button"
            onClick={handlePreviewRulesImport}
            className="rounded border border-outline-variant bg-surface-container-high px-3 py-1.5 text-xs font-semibold text-on-surface hover:bg-surface-container-highest"
          >
            Preview Rules Import
          </button>

          {rulesPreview && (
            <div className="rounded-sm border border-outline-variant bg-surface-container-lowest p-3 text-xs">
              {!rulesPreview.valid ? (
                <p className="text-error">{rulesPreview.error}</p>
              ) : (
                <div className="space-y-2">
                  <p className="font-semibold text-on-surface">
                    Import Preview: {rulesPreview.validCount} valid ·{' '}
                    {rulesPreview.invalidCount} invalid · {rulesPreview.duplicateCount}{' '}
                    duplicate · {rulesPreview.skippedCount} skipped
                  </p>
                  {rulesImportMode === 'replace' && (
                    <label className="flex items-center gap-2 text-warning">
                      <input
                        type="checkbox"
                        checked={confirmReplaceRules}
                        onChange={(e) => setConfirmReplaceRules(e.target.checked)}
                      />
                      <span>Confirm replacing all existing allowlist and blocklist rules</span>
                    </label>
                  )}
                  <button
                    type="button"
                    disabled={
                      rulesPreview.validCount === 0 ||
                      (rulesImportMode === 'replace' && !confirmReplaceRules)
                    }
                    onClick={() => void handleApplyRulesImport()}
                    className="rounded bg-primary px-3 py-1.5 text-xs font-semibold text-[#04140D] hover:bg-[#34D399] disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    Apply Rules Import
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </Card>

      {/* Audit Log Export / Import */}
      <Card
        code="PORTABILITY // AUDIT HISTORY"
        title="Scan Audit Log Portability & Retention"
        subtitle="Export or restore historical inspection logs. Query parameters and secrets are excluded."
      >
        <div className="mb-4 flex items-start gap-2 rounded-sm border border-warning/40 bg-warning-container/40 p-3 text-[11px] text-on-warning-container">
          <AlertTriangle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-warning" />
          <div>
            <p className="font-semibold">Privacy Notice Before Exporting Scan History</p>
            <p className="mt-0.5 opacity-90">
              Exported audit logs contain visited hostnames and timestamps from your browser. Query parameters, URL fragments, credentials, cookies, and provider Auth-Keys are never exported.
            </p>
            <label className="mt-2 inline-flex items-center gap-1.5 font-medium">
              <input
                type="checkbox"
                checked={confirmAuditExportWarning}
                onChange={(e) => setConfirmAuditExportWarning(e.target.checked)}
              />
              <span>I understand this export includes visited domains/timestamps</span>
            </label>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={!confirmAuditExportWarning || history.length === 0}
            onClick={handleExportAuditJson}
            className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container-high px-3 py-1.5 text-xs font-semibold text-on-surface hover:bg-surface-container-highest disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Download aria-hidden="true" className="h-3.5 w-3.5" />
            Export Audit Log JSON
          </button>
          <button
            type="button"
            disabled={!confirmAuditExportWarning || history.length === 0}
            onClick={handleExportAuditCsv}
            className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container-high px-3 py-1.5 text-xs font-semibold text-on-surface hover:bg-surface-container-highest disabled:cursor-not-allowed disabled:opacity-50"
          >
            <FileSpreadsheet aria-hidden="true" className="h-3.5 w-3.5" />
            Export Audit Log CSV
          </button>
        </div>

        <div className="mt-4 space-y-3 border-t border-outline-variant pt-4">
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded border border-outline-variant bg-surface-container-high px-3 py-1.5 font-semibold text-on-surface hover:bg-surface-container-highest">
              <Upload aria-hidden="true" className="h-3.5 w-3.5" />
              <span>Upload Audit Log JSON</span>
              <input
                type="file"
                accept=".json,application/json"
                aria-label="Upload audit log JSON file"
                onChange={(e) => void handleAuditFileUpload(e)}
                className="sr-only"
              />
            </label>
          </div>

          <textarea
            aria-label="Paste audit log JSON for import preview"
            rows={3}
            placeholder='Paste exported audit log JSON ({"schemaVersion": 1, "records": [...]})'
            value={auditImportText}
            onChange={(e) => setAuditImportText(e.target.value)}
            className="w-full rounded-sm border border-outline-variant bg-surface-container-lowest p-2.5 font-mono text-[11px] text-on-surface placeholder:text-outline"
          />

          <button
            type="button"
            onClick={handlePreviewAuditImport}
            className="rounded border border-outline-variant bg-surface-container-high px-3 py-1.5 text-xs font-semibold text-on-surface hover:bg-surface-container-highest"
          >
            Preview Audit Log Import
          </button>

          {auditPreview && (
            <div className="rounded-sm border border-outline-variant bg-surface-container-lowest p-3 text-xs">
              {!auditPreview.valid ? (
                <p className="text-error">{auditPreview.error}</p>
              ) : (
                <div className="space-y-2">
                  <p className="font-semibold text-on-surface">
                    Audit Preview: {auditPreview.validCount} valid new ·{' '}
                    {auditPreview.duplicateCount} duplicate ·{' '}
                    {auditPreview.invalidCount} invalid
                  </p>
                  <button
                    type="button"
                    disabled={auditPreview.recordsToImport.length === 0}
                    onClick={() => void handleApplyAuditImport()}
                    className="rounded bg-primary px-3 py-1.5 text-xs font-semibold text-[#04140D] hover:bg-[#34D399] disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    Import Historical Records
                  </button>
                </div>
              )}
            </div>
          )}
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-4 border-t border-outline-variant pt-4">
          <div>
            <label
              htmlFor="history-limit-select"
              className="text-xs font-semibold text-on-surface"
            >
              Maximum retained scan records
            </label>
            <p className="text-[11px] text-on-surface-variant">
              Older entries are automatically pruned in chrome.storage.local.
            </p>
          </div>
          <select
            id="history-limit-select"
            value={settings.maxHistoryEntries}
            onChange={(e) => void updateHistoryLimit(Number(e.target.value))}
            className="rounded-sm border border-outline-variant bg-surface-container-lowest px-3 py-1.5 text-xs text-on-surface"
          >
            <option value={25}>25 entries</option>
            <option value={50}>50 entries</option>
            <option value={100}>100 entries</option>
            <option value={200}>200 entries</option>
          </select>
        </div>

        <div className="mt-4 flex flex-wrap gap-2 border-t border-outline-variant pt-4">
          <button
            type="button"
            onClick={() => void handleClearHistory()}
            className="rounded border border-outline-variant bg-surface-container-high px-3 py-1.5 text-xs font-semibold text-on-surface hover:bg-surface-container-highest"
          >
            Clear Scan History
          </button>
          <button
            type="button"
            onClick={() => void handleResetAll()}
            className="rounded border border-error/40 bg-error-container/70 px-3 py-1.5 text-xs font-semibold text-on-error-container hover:bg-error hover:text-on-error"
          >
            Reset All Local Storage
          </button>
        </div>
      </Card>

      {/* Dismissed Warnings Management */}
      <Card
        code="OVERRIDES // DISMISSED ORIGINS"
        title="Dismissed Warnings"
        subtitle="Origins where you dismissed the in-page warning banner. Dismissing a warning never allowlists a domain."
      >
        {dismissedWarnings.length === 0 ? (
          <p className="text-xs text-outline">No dismissed warning origins recorded.</p>
        ) : (
          <div className="space-y-3">
            <ul className="divide-y divide-outline-variant border border-outline-variant bg-surface-container-lowest">
              {dismissedWarnings.map((item) => (
                <li
                  key={item.origin}
                  className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
                >
                  <div>
                    <span className="font-mono font-medium text-on-surface">{item.origin}</span>
                    <span className="ml-2 font-mono text-[11px] text-outline">
                      Dismissed {formatTimestamp(item.dismissedAt)}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleRestoreWarning(item.origin)}
                    className="inline-flex items-center gap-1 rounded-sm border border-outline-variant bg-surface-container-high px-2.5 py-1 text-[11px] font-semibold text-on-surface hover:border-primary/50 hover:text-primary"
                  >
                    <RotateCcw aria-hidden="true" className="h-3 w-3" />
                    Restore Warnings
                  </button>
                </li>
              ))}
            </ul>

            <div className="flex flex-wrap items-center gap-3 border-t border-outline-variant pt-3 text-xs">
              <label className="flex items-center gap-1.5 text-on-surface-variant">
                <input
                  type="checkbox"
                  checked={confirmClearDismissed}
                  onChange={(e) => setConfirmClearDismissed(e.target.checked)}
                />
                <span>Confirm clearing all dismissed origins</span>
              </label>
              <button
                type="button"
                disabled={!confirmClearDismissed}
                onClick={() => void handleClearAllDismissed()}
                className="rounded border border-error/40 bg-error-container/70 px-3 py-1.5 text-xs font-semibold text-on-error-container hover:bg-error hover:text-on-error disabled:cursor-not-allowed disabled:opacity-50"
              >
                Clear All Dismissed
              </button>
            </div>
          </div>
        )}
      </Card>

      <CustomBrandsSection
        customBrands={customBrands}
        onCustomBrandsChange={(next) => onCustomBrandsChange?.(next)}
        onStatus={setStatusMessage}
        onError={(msg) => setErrorMessage(msg || null)}
      />
    </div>
  );
}

interface SettingToggleRowProps {
  id: string;
  label: string;
  description: string;
  checked: boolean;
  onToggle: () => void;
}

function SettingToggleRow({
  id,
  label,
  description,
  checked,
  onToggle,
}: SettingToggleRowProps) {
  return (
    <div className="flex items-center justify-between gap-4 py-3 first:pt-0 last:pb-0">
      <div>
        <label htmlFor={id} className="text-xs font-semibold text-on-surface">
          {label}
        </label>
        <p className="mt-0.5 text-[11px] text-on-surface-variant">{description}</p>
      </div>
      <button
        id={id}
        type="button"
        role="switch"
        aria-checked={checked}
        onClick={onToggle}
        className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border transition-colors ${
          checked
            ? 'border-primary bg-primary'
            : 'border-outline-variant bg-surface-container-highest'
        }`}
      >
        <span
          className={`inline-block h-3.5 w-3.5 transform rounded-full transition-transform ${
            checked ? 'translate-x-4 bg-on-primary' : 'translate-x-0.5 bg-on-surface'
          }`}
        />
      </button>
    </div>
  );
}
