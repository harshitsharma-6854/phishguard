import { APP_PHASE, APP_VERSION } from '@/shared/constants';
import {
  type ExtensionMessage,
  type MessageResponseMap,
  isExtensionMessage,
} from '@/shared/messages';
import { isInspectableUrl } from '@/shared/urlUtils';
import { normalizeOrigin, type PhishGuardRepository } from '@/storage/repository';
import type { ScanOrchestrator } from './scanOrchestrator';

const CONTENT_SCRIPT_ALLOWED_MESSAGE_TYPES = new Set<ExtensionMessage['type']>([
  'PING',
  'CONTENT_PAGE_READY',
  'CONTENT_DOM_MUTATION',
  'DISMISS_WARNING_ORIGIN',
  'OPEN_DASHBOARD_FOR_TAB',
  'CHECK_OUTBOUND_LINK',
]);

function isValidRuntimeId(sender: chrome.runtime.MessageSender | undefined): boolean {
  if (
    sender?.id &&
    typeof chrome !== 'undefined' &&
    chrome.runtime?.id &&
    sender.id !== chrome.runtime.id
  ) {
    return false;
  }
  return true;
}

function getExpectedExtensionOrigin(): string | null {
  if (typeof chrome !== 'undefined' && chrome.runtime?.id) {
    return `chrome-extension://${chrome.runtime.id}`;
  }
  return null;
}

function isUntrustedTabOrContentSender(
  sender: chrome.runtime.MessageSender | undefined,
): boolean {
  if (!sender) {
    return false;
  }

  const expectedExtOrigin = getExpectedExtensionOrigin();
  const senderUrl = typeof sender.url === 'string' ? sender.url : '';
  const rawOrigin = (sender as { origin?: unknown }).origin;
  const senderOrigin = typeof rawOrigin === 'string' ? rawOrigin : '';

  if (senderUrl) {
    if (expectedExtOrigin) {
      return (
        !senderUrl.startsWith(`${expectedExtOrigin}/`) &&
        senderUrl !== expectedExtOrigin
      );
    }
    return !senderUrl.startsWith('chrome-extension://');
  }

  if (senderOrigin) {
    if (expectedExtOrigin) {
      return senderOrigin !== expectedExtOrigin;
    }
    return !senderOrigin.startsWith('chrome-extension://');
  }

  if (sender.tab) {
    const tabUrl = sender.tab.url ?? '';
    if (expectedExtOrigin && tabUrl.startsWith(`${expectedExtOrigin}/`)) {
      return false;
    }
    if (!expectedExtOrigin && tabUrl.startsWith('chrome-extension://')) {
      return false;
    }
    return true;
  }

  return false;
}

export interface MessageRouterDeps {
  repository: PhishGuardRepository;
  orchestrator: ScanOrchestrator;
  resolveActiveTab?: () => Promise<{ id?: number; url?: string } | null>;
}

async function defaultResolveActiveTab(): Promise<{ id?: number; url?: string } | null> {
  if (typeof chrome === 'undefined' || !chrome.tabs?.query) {
    return null;
  }
  const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  return tabs[0] ?? null;
}

async function broadcastToTabs(message: ExtensionMessage): Promise<void> {
  if (typeof chrome === 'undefined' || !chrome.tabs?.query || !chrome.tabs?.sendMessage) {
    return;
  }
  try {
    const tabs = await chrome.tabs.query({});
    await Promise.all(
      tabs
        .filter((t) => typeof t.id === 'number')
        .map((t) => chrome.tabs.sendMessage(t.id!, message).catch(() => {})),
    );
  } catch {
    // Ignore broadcast failures on restricted tabs
  }
}

export function createMessageHandler(deps: MessageRouterDeps) {
  const resolveActiveTab = deps.resolveActiveTab ?? defaultResolveActiveTab;

  return async function handleMessage(
    rawMessage: unknown,
    sender: chrome.runtime.MessageSender,
  ): Promise<MessageResponseMap[ExtensionMessage['type']] | { ok: false; error: string }> {
    if (!isValidRuntimeId(sender)) {
      return { ok: false, error: 'Rejected message from unrecognized extension ID.' };
    }

    if (!isExtensionMessage(rawMessage)) {
      return { ok: false, error: 'Unsupported or malformed extension message.' };
    }

    const fromContentOrTab = isUntrustedTabOrContentSender(sender);
    if (fromContentOrTab && !CONTENT_SCRIPT_ALLOWED_MESSAGE_TYPES.has(rawMessage.type)) {
      return {
        ok: false,
        error: `Unauthorized sender for privileged action (${rawMessage.type}).`,
      };
    }

    switch (rawMessage.type) {
      case 'PING':
        return {
          ok: true,
          version: APP_VERSION,
          phase: APP_PHASE,
        };

      case 'SCAN_ACTIVE_TAB': {
        let targetTabId = rawMessage.payload?.tabId;
        let targetUrl = rawMessage.payload?.url;

        if (!targetUrl) {
          const activeTab = await resolveActiveTab();
          targetTabId = targetTabId ?? activeTab?.id;
          targetUrl = activeTab?.url;
        }

        if (!targetUrl) {
          return {
            ok: false,
            error:
              'Active tab URL is unavailable. Open an HTTP or HTTPS page to inspect it.',
          };
        }

        if (!isInspectableUrl(targetUrl)) {
          return {
            ok: false,
            error: `Cannot inspect internal or non-web URL (${targetUrl.split(':')[0] ?? 'unknown'}:).`,
          };
        }

        try {
          const assessment = await deps.orchestrator.scanUrl({
            rawUrl: targetUrl,
            tabId: targetTabId,
            collectDomSignals: true,
          });
          return { ok: true, assessment };
        } catch (error) {
          return {
            ok: false,
            error: error instanceof Error ? error.message : 'Scan failed.',
          };
        }
      }

      case 'GET_TAB_ASSESSMENT': {
        const assessment = await deps.repository.getTabAssessment(
          rawMessage.payload.tabId,
        );
        return { ok: true, assessment };
      }

      case 'GET_DASHBOARD_STATE': {
        const [
          settings,
          history,
          rules,
          threatProviders,
          dismissedWarnings,
          customBrands,
          urlhausKey,
          downloadAlerts,
        ] = await Promise.all([
          deps.repository.getSettings(),
          deps.repository.getHistory(),
          deps.repository.getRules(),
          deps.orchestrator.getThreatProviderStatuses(),
          deps.repository.getDismissedWarnings(),
          deps.repository.getCustomBrands(),
          deps.repository.getUrlhausAuthKey(),
          deps.repository.getDownloadAlerts(),
        ]);

        return {
          ok: true,
          settings,
          history,
          rules,
          modules: deps.orchestrator.getModuleDescriptors(),
          threatProviders,
          dismissedWarnings,
          customBrands,
          urlhausKeyConfigured: Boolean(urlhausKey),
          downloadAlerts,
        };
      }

      case 'UPDATE_SETTINGS': {
        const settings = await deps.repository.updateSettings(
          rawMessage.payload.patch,
        );
        await deps.orchestrator.syncScheduledRefreshes();
        return { ok: true, settings };
      }

      case 'UPDATE_USER_RULES': {
        const { action, list, domain } = rawMessage.payload;
        if (action === 'add') {
          const result = await deps.repository.addDomainRule(list, domain);
          return {
            ok: !result.error,
            rules: result.rules,
            error: result.error,
          };
        }
        const rules = await deps.repository.removeDomainRule(list, domain);
        return { ok: true, rules };
      }

      case 'REPLACE_USER_RULES': {
        const result = await deps.repository.importRules(
          rawMessage.payload.rules,
          rawMessage.payload.mode,
        );
        return {
          ok: true,
          rules: result.rules,
          addedCount: result.addedCount,
        };
      }

      case 'IMPORT_AUDIT_LOG': {
        const result = await deps.repository.importHistoricalAssessments(
          rawMessage.payload.records,
        );
        return {
          ok: true,
          importedCount: result.importedCount,
          skippedDuplicateCount: result.skippedDuplicateCount,
          history: result.history,
        };
      }

      case 'REFRESH_THREAT_FEEDS': {
        try {
          const threatProviders = await deps.orchestrator.refreshThreatFeeds(
            rawMessage.payload?.providerId,
          );
          return { ok: true, threatProviders };
        } catch (error) {
          return {
            ok: false,
            threatProviders: await deps.orchestrator.getThreatProviderStatuses(),
            error: error instanceof Error ? error.message : 'Feed refresh failed.',
          };
        }
      }

      case 'CLEAR_THREAT_CACHE': {
        const threatProviders = await deps.orchestrator.clearThreatCaches(
          rawMessage.payload?.providerId,
        );
        return { ok: true, threatProviders };
      }

      case 'SET_URLHAUS_AUTH_KEY': {
        const configured = await deps.repository.setUrlhausAuthKey(
          rawMessage.payload.authKey,
        );
        await deps.orchestrator.syncScheduledRefreshes();
        const threatProviders = await deps.orchestrator.getThreatProviderStatuses();
        return { ok: true, configured, threatProviders };
      }

      case 'GET_DISMISSED_WARNINGS': {
        const dismissedWarnings = await deps.repository.getDismissedWarnings();
        return { ok: true, dismissedWarnings };
      }

      case 'DISMISS_WARNING_ORIGIN': {
        let targetOrigin = rawMessage.payload.origin;
        if (fromContentOrTab) {
          const senderOrigin = normalizeOrigin(sender.url ?? sender.tab?.url ?? '');
          const requestedOrigin = normalizeOrigin(targetOrigin);
          if (!senderOrigin || !requestedOrigin || senderOrigin !== requestedOrigin) {
            return {
              ok: false,
              error: 'Content scripts may only dismiss warnings for their own origin.',
            };
          }
          targetOrigin = senderOrigin;
        }
        const dismissedWarnings = await deps.repository.dismissWarningOrigin(targetOrigin);
        return { ok: true, dismissedWarnings };
      }

      case 'RESTORE_WARNING_ORIGIN': {
        const dismissedWarnings = await deps.repository.restoreWarningOrigin(
          rawMessage.payload.origin,
        );
        await broadcastToTabs({
          type: 'RESTORE_WARNING_ORIGIN',
          payload: { origin: rawMessage.payload.origin },
        });
        return { ok: true, dismissedWarnings };
      }

      case 'CLEAR_DISMISSED_WARNINGS': {
        const dismissedWarnings = await deps.repository.clearDismissedWarnings();
        await broadcastToTabs({ type: 'CLEAR_DISMISSED_WARNINGS' });
        return { ok: true, dismissedWarnings };
      }

      case 'GET_CUSTOM_BRANDS': {
        const customBrands = await deps.repository.getCustomBrands();
        return { ok: true, customBrands };
      }

      case 'SAVE_CUSTOM_BRAND': {
        const result = await deps.repository.saveCustomBrand(rawMessage.payload);
        return {
          ok: !result.error,
          customBrands: result.customBrands,
          error: result.error,
        };
      }

      case 'TOGGLE_CUSTOM_BRAND': {
        const result = await deps.repository.toggleCustomBrand(
          rawMessage.payload.id,
          rawMessage.payload.enabled,
        );
        return {
          ok: !result.error,
          customBrands: result.customBrands,
          error: result.error,
        };
      }

      case 'DELETE_CUSTOM_BRAND': {
        const customBrands = await deps.repository.deleteCustomBrand(
          rawMessage.payload.id,
        );
        return { ok: true, customBrands };
      }

      case 'IMPORT_CUSTOM_BRANDS': {
        const result = await deps.repository.importCustomBrands(
          rawMessage.payload.brands,
          rawMessage.payload.mode,
        );
        return {
          ok: true,
          customBrands: result.customBrands,
          addedCount: result.addedCount,
          updatedCount: result.updatedCount,
          skippedCount: result.skippedCount,
        };
      }

      case 'CLEAR_HISTORY': {
        await deps.repository.clearHistory();
        return { ok: true };
      }

      case 'CLEAR_ALL_DATA': {
        await deps.repository.clearAllData();
        await deps.orchestrator.syncScheduledRefreshes();
        return { ok: true };
      }

      case 'CONTENT_PAGE_READY':
      case 'CONTENT_DOM_MUTATION': {
        const settings = await deps.repository.getSettings();
        const tabUrl = sender.tab?.url;
        const tabId = sender.tab?.id;

        if (
          !settings.contentInspectionEnabled ||
          !settings.autoScanOnNavigation ||
          !tabUrl ||
          !isInspectableUrl(tabUrl)
        ) {
          return {
            ok: true,
            recorded: false,
            outboundLinkGuardEnabled: settings.outboundLinkGuardEnabled !== false,
            strictSubmitActive: false,
          };
        }

        const assessment = await deps.orchestrator.scanUrl({
          rawUrl: tabUrl,
          tabId,
          pageSignals: rawMessage.payload.signals,
          collectDomSignals: false,
        });
        return {
          ok: true,
          recorded: true,
          warningTriggered: Boolean(
            assessment.behaviorTelemetry?.protection?.warningBannerTriggered,
          ),
          outboundLinkGuardEnabled: settings.outboundLinkGuardEnabled !== false,
          strictSubmitActive:
            Boolean(settings.strictSubmitGuardEnabled) &&
            assessment.verdict === 'high' &&
            !(await deps.repository.isWarningDismissed(assessment.origin)),
        };
      }

      case 'PRE_SCAN_URL': {
        const targetUrl = rawMessage.payload.url;
        if (!isInspectableUrl(targetUrl)) {
          return {
            ok: false,
            error: 'Only HTTP and HTTPS links can be pre-scanned by PhishGuard.',
          };
        }
        try {
          const assessment = await deps.orchestrator.preScanUrl(targetUrl);
          return { ok: true, assessment };
        } catch (error) {
          return {
            ok: false,
            error: error instanceof Error ? error.message : 'Link pre-scan failed.',
          };
        }
      }

      case 'CHECK_OUTBOUND_LINK': {
        const senderOrigin = sender.tab?.url
          ? (normalizeOrigin(sender.tab.url) ?? undefined)
          : rawMessage.payload.currentOrigin;
        const result = await deps.orchestrator.checkOutboundLink(
          rawMessage.payload.url,
          senderOrigin,
        );
        return { ok: true, ...result };
      }

      case 'CLEAR_DOWNLOAD_ALERTS': {
        await deps.repository.clearDownloadAlerts();
        return { ok: true };
      }

      case 'OPEN_DASHBOARD_FOR_TAB': {
        if (typeof chrome !== 'undefined' && chrome.tabs?.create) {
          const params = new URLSearchParams({ tab: 'analysis' });
          if (rawMessage.payload?.assessmentId) {
            params.set('assessmentId', rawMessage.payload.assessmentId);
          }
          await chrome.tabs.create({
            url: chrome.runtime.getURL(`dashboard.html?${params.toString()}`),
          });
        }
        return { ok: true };
      }

      case 'SHOW_RISK_WARNING':
        return { ok: false, displayed: false };

      case 'COLLECT_PAGE_SIGNALS':
        return {
          ok: false,
          error: 'COLLECT_PAGE_SIGNALS is handled by content scripts, not background.',
        };
    }
  };
}
