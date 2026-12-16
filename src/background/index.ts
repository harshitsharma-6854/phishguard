import { evaluateDownloadRisk } from '@/downloads/downloadGuard';
import { NavigationMonitor } from '@/navigation/navigationMonitor';
import { t } from '@/shared/i18n';
import { isInspectableUrl } from '@/shared/urlUtils';
import { PhishGuardRepository } from '@/storage/repository';
import { createDefaultStorageAdapter } from '@/storage/storageAdapter';
import { createMessageHandler } from './messageRouter';
import { ScanOrchestrator } from './scanOrchestrator';

const CONTEXT_MENU_INSPECT_LINK_ID = 'phishguard-inspect-link';

const repository = new PhishGuardRepository(createDefaultStorageAdapter());
const orchestrator = new ScanOrchestrator(repository, {
  permissionCheckFn: async (originPattern) => {
    if (typeof chrome === 'undefined' || !chrome.permissions?.contains) {
      return true;
    }
    try {
      return await chrome.permissions.contains({ origins: [originPattern] });
    } catch {
      return false;
    }
  },
});
const handleMessage = createMessageHandler({ repository, orchestrator });

let downloadListenerAttached = false;

function registerContextMenus(): void {
  if (typeof chrome === 'undefined' || !chrome.contextMenus?.create) {
    return;
  }
  try {
    chrome.contextMenus.removeAll(() => {
      void chrome.runtime.lastError;
      chrome.contextMenus.create(
        {
          id: CONTEXT_MENU_INSPECT_LINK_ID,
          title: t('contextInspectLink'),
          contexts: ['link'],
        },
        () => {
          void chrome.runtime.lastError;
        },
      );
    });
  } catch {
    // Ignore context menu registration failures
  }
}

function attachDownloadGuardListener(): void {
  if (
    downloadListenerAttached ||
    typeof chrome === 'undefined' ||
    !chrome.downloads?.onCreated
  ) {
    return;
  }
  downloadListenerAttached = true;

  chrome.downloads.onCreated.addListener((item) => {
    void (async () => {
      const settings = await repository.getSettings();
      if (!settings.downloadGuardEnabled) {
        return;
      }
      const rawUrl = item.finalUrl || item.url;
      if (!rawUrl || !isInspectableUrl(rawUrl)) {
        return;
      }

      let sourceVerdict: 'not_evaluated' | 'low' | 'moderate' | 'elevated' | 'high' =
        'not_evaluated';
      try {
        const assessment = await orchestrator.preScanUrl(rawUrl);
        sourceVerdict = assessment.verdict;
      } catch {
        // Fallback to metadata-only evaluation
      }

      const alert = evaluateDownloadRisk({
        id: `dl-${item.id}-${Date.now()}`,
        filename: item.filename || '',
        url: rawUrl,
        sourceVerdict,
      });

      if (!alert) {
        return;
      }

      await repository.recordDownloadAlert(alert);

      if (settings.highRiskAlertsEnabled && chrome.notifications?.create) {
        try {
          chrome.notifications.create(`phishguard-dl-${item.id}`, {
            type: 'basic',
            iconUrl: chrome.runtime.getURL('icons/icon-128.png'),
            title: `PhishGuard Download Alert (${alert.hostname})`,
            message: `${alert.filename}: ${alert.reasons[0] ?? 'Suspicious download characteristics.'}`,
            priority: alert.verdict === 'high' ? 2 : 1,
          });
        } catch {
          // Notification failure must not throw
        }
      }
    })();
  });
}

if (typeof chrome !== 'undefined' && chrome.contextMenus?.onClicked) {
  chrome.contextMenus.onClicked.addListener((info) => {
    if (
      info.menuItemId === CONTEXT_MENU_INSPECT_LINK_ID &&
      info.linkUrl &&
      isInspectableUrl(info.linkUrl)
    ) {
      const targetUrl = chrome.runtime.getURL(
        `popup.html?targetUrl=${encodeURIComponent(info.linkUrl)}&autoScan=1`,
      );
      if (chrome.windows?.create) {
        void chrome.windows
          .create({
            url: targetUrl,
            type: 'popup',
            width: 420,
            height: 600,
          })
          .catch(() => chrome.tabs?.create({ url: targetUrl }));
      } else if (chrome.tabs?.create) {
        void chrome.tabs.create({ url: targetUrl });
      }
    }
  });
}

if (typeof chrome !== 'undefined' && chrome.permissions?.onAdded) {
  chrome.permissions.onAdded.addListener((perms) => {
    if (perms.permissions?.includes('downloads')) {
      attachDownloadGuardListener();
    }
  });
}

const navigationMonitor = new NavigationMonitor(async (event) => {
  orchestrator.recordNavigationEvent(event);

  if (event.phase === 'before_navigate') {
    orchestrator.invalidateTabScans(event.tabId);
    return;
  }
  if (event.phase !== 'completed' && event.phase !== 'history_state_updated') {
    return;
  }
  const settings = await repository.getSettings();
  if (!settings.navigationMonitoringEnabled || !settings.autoScanOnNavigation) {
    return;
  }
  await orchestrator.scanUrl({
    rawUrl: event.url,
    tabId: event.tabId,
    collectDomSignals: settings.contentInspectionEnabled,
  });
});

chrome.runtime.onInstalled.addListener(() => {
  registerContextMenus();
  attachDownloadGuardListener();
  void repository.initialize().then(() => orchestrator.syncScheduledRefreshes());
});

chrome.runtime.onStartup.addListener(() => {
  registerContextMenus();
  attachDownloadGuardListener();
  void repository.initialize().then(() => orchestrator.syncScheduledRefreshes());
});

if (typeof chrome !== 'undefined' && chrome.alarms?.onAlarm) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    void orchestrator.handleRefreshAlarm(alarm.name);
  });
}

chrome.tabs.onRemoved.addListener((tabId) => {
  navigationMonitor.clearTab(tabId);
  orchestrator.clearTabState(tabId);
  void repository.clearTabAssessment(tabId);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  void handleMessage(message, sender)
    .then((response) => {
      sendResponse(response);
    })
    .catch((error: unknown) => {
      sendResponse({
        ok: false,
        error: error instanceof Error ? error.message : 'Unexpected background error.',
      });
    });
  return true;
});

navigationMonitor.attach();
attachDownloadGuardListener();
void repository.initialize().then(() => orchestrator.syncScheduledRefreshes());
