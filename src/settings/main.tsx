import { StrictMode, useCallback, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { ArrowLeft } from 'lucide-react';
import { BrandMark } from '@/components/BrandMark';
import { PrivacyNotice } from '@/components/PrivacyNotice';
import { DEFAULT_SETTINGS, DEFAULT_USER_RULES } from '@/shared/constants';
import { sendRuntimeMessage } from '@/shared/messages';
import type {
  CustomBrandEntry,
  DismissedWarningEntry,
  ExtensionSettings,
  ScanHistoryEntry,
  ThreatProviderStatus,
  UserRuleLists,
} from '@/shared/types';
import { t } from '@/shared/i18n';
import { SettingsPanel } from './SettingsPanel';
import '@/styles/index.css';

function OptionsApp() {
  const [settings, setSettings] = useState<ExtensionSettings>(DEFAULT_SETTINGS);
  const [rules, setRules] = useState<UserRuleLists>(DEFAULT_USER_RULES);
  const [history, setHistory] = useState<ScanHistoryEntry[]>([]);
  const [providers, setProviders] = useState<ThreatProviderStatus[]>([]);
  const [dismissedWarnings, setDismissedWarnings] = useState<DismissedWarningEntry[]>([]);
  const [customBrands, setCustomBrands] = useState<CustomBrandEntry[]>([]);
  const [urlhausKeyConfigured, setUrlhausKeyConfigured] = useState(false);
  const [loading, setLoading] = useState(true);

  const loadState = useCallback(async () => {
    try {
      const response = await sendRuntimeMessage({ type: 'GET_DASHBOARD_STATE' });
      if (response.ok) {
        setSettings(response.settings);
        setRules(response.rules);
        setHistory(response.history);
        setProviders(response.threatProviders);
        setDismissedWarnings(response.dismissedWarnings);
        setCustomBrands(response.customBrands);
        setUrlhausKeyConfigured(response.urlhausKeyConfigured);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadState();
  }, [loadState]);

  function openDashboard() {
    if (typeof chrome !== 'undefined' && chrome.tabs?.create) {
      void chrome.tabs.create({ url: chrome.runtime.getURL('dashboard.html') });
    }
  }

  return (
    <div className="min-h-screen bg-background text-on-surface">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-primary focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:text-on-primary"
      >
        {t('skipToMainContent')}
      </a>
      <header className="soc-header-bar">
        <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-4 px-6 py-3.5">
          <div className="flex items-center gap-3">
            <BrandMark />
            <span className="hidden h-5 w-px bg-outline-variant sm:inline-block" />
            <h2 className="font-mono text-xs font-semibold uppercase tracking-wider text-on-surface-variant">
              PhishGuard Settings
            </h2>
          </div>

          <button
            type="button"
            onClick={openDashboard}
            className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container-high px-3 py-1.5 text-xs font-semibold text-on-surface hover:bg-surface-container-highest"
          >
            <ArrowLeft aria-hidden="true" className="h-3.5 w-3.5" />
            {t('popupOpenDashboard')}
          </button>
        </div>
      </header>

      <main id="main-content" className="mx-auto max-w-5xl space-y-6 px-6 py-6">
        <PrivacyNotice />

        {loading ? (
          <p className="font-mono text-xs text-on-surface-variant">Loading settings…</p>
        ) : (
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
            onDataCleared={() => void loadState()}
          />
        )}
      </main>
    </div>
  );
}

const rootElement = document.getElementById('root');
if (rootElement) {
  createRoot(rootElement).render(
    <StrictMode>
      <OptionsApp />
    </StrictMode>,
  );
}
