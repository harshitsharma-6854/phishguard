import type {
  CustomBrandEntry,
  DismissedWarningEntry,
  DownloadRiskRecord,
  ExplainableAssessment,
  ExtensionSettings,
  ModuleDescriptor,
  PageSignals,
  RiskVerdict,
  ScanHistoryEntry,
  ThreatProviderStatus,
  UserRuleLists,
} from './types';

export interface WarningBannerPayload {
  assessmentId: string;
  hostname: string;
  verdict: RiskVerdict;
  score: number | null;
  reason: string;
  strictSubmitActive?: boolean;
}

export type ExtensionMessage =
  | { type: 'PING' }
  | { type: 'SCAN_ACTIVE_TAB'; payload?: { tabId?: number; url?: string } }
  | { type: 'GET_TAB_ASSESSMENT'; payload: { tabId: number } }
  | { type: 'GET_DASHBOARD_STATE' }
  | { type: 'UPDATE_SETTINGS'; payload: { patch: Partial<ExtensionSettings> } }
  | {
      type: 'UPDATE_USER_RULES';
      payload: {
        action: 'add' | 'remove';
        list: 'allowlist' | 'blocklist';
        domain: string;
      };
    }
  | {
      type: 'REPLACE_USER_RULES';
      payload: { rules: UserRuleLists; mode: 'merge' | 'replace' };
    }
  | {
      type: 'IMPORT_AUDIT_LOG';
      payload: { records: ScanHistoryEntry[] };
    }
  | { type: 'REFRESH_THREAT_FEEDS'; payload?: { providerId?: string } }
  | { type: 'CLEAR_THREAT_CACHE'; payload?: { providerId?: string } }
  | { type: 'SET_URLHAUS_AUTH_KEY'; payload: { authKey: string } }
  | { type: 'GET_DISMISSED_WARNINGS' }
  | { type: 'DISMISS_WARNING_ORIGIN'; payload: { origin: string } }
  | { type: 'RESTORE_WARNING_ORIGIN'; payload: { origin: string } }
  | { type: 'CLEAR_DISMISSED_WARNINGS' }
  | { type: 'GET_CUSTOM_BRANDS' }
  | {
      type: 'SAVE_CUSTOM_BRAND';
      payload: {
        id?: string;
        brandName: string;
        officialDomain: string;
        commonVariants?: string[];
        aliases?: string[];
        description?: string;
        enabled?: boolean;
      };
    }
  | { type: 'TOGGLE_CUSTOM_BRAND'; payload: { id: string; enabled: boolean } }
  | { type: 'DELETE_CUSTOM_BRAND'; payload: { id: string } }
  | {
      type: 'IMPORT_CUSTOM_BRANDS';
      payload: { brands: CustomBrandEntry[]; mode: 'merge' | 'replace' };
    }
  | { type: 'CLEAR_HISTORY' }
  | { type: 'CLEAR_ALL_DATA' }
  | { type: 'COLLECT_PAGE_SIGNALS' }
  | { type: 'CONTENT_PAGE_READY'; payload: { signals: PageSignals } }
  | { type: 'CONTENT_DOM_MUTATION'; payload: { signals: PageSignals } }
  | { type: 'SHOW_RISK_WARNING'; payload: WarningBannerPayload }
  | { type: 'OPEN_DASHBOARD_FOR_TAB'; payload?: { assessmentId?: string } }
  | { type: 'PRE_SCAN_URL'; payload: { url: string } }
  | { type: 'CHECK_OUTBOUND_LINK'; payload: { url: string; currentOrigin?: string } }
  | { type: 'CLEAR_DOWNLOAD_ALERTS' };

export interface MessageResponseMap {
  PING: { ok: true; version: string; phase: string };
  SCAN_ACTIVE_TAB: {
    ok: boolean;
    assessment?: ExplainableAssessment;
    error?: string;
  };
  GET_TAB_ASSESSMENT: {
    ok: boolean;
    assessment: ExplainableAssessment | null;
  };
  GET_DASHBOARD_STATE: {
    ok: boolean;
    settings: ExtensionSettings;
    history: ScanHistoryEntry[];
    rules: UserRuleLists;
    modules: ModuleDescriptor[];
    threatProviders: ThreatProviderStatus[];
    dismissedWarnings: DismissedWarningEntry[];
    customBrands: CustomBrandEntry[];
    urlhausKeyConfigured: boolean;
    downloadAlerts?: DownloadRiskRecord[];
  };
  UPDATE_SETTINGS: {
    ok: boolean;
    settings: ExtensionSettings;
  };
  UPDATE_USER_RULES: {
    ok: boolean;
    rules: UserRuleLists;
    error?: string;
  };
  REPLACE_USER_RULES: {
    ok: boolean;
    rules: UserRuleLists;
    addedCount: number;
  };
  IMPORT_AUDIT_LOG: {
    ok: boolean;
    importedCount: number;
    skippedDuplicateCount: number;
    history: ScanHistoryEntry[];
  };
  REFRESH_THREAT_FEEDS: {
    ok: boolean;
    threatProviders: ThreatProviderStatus[];
    error?: string;
  };
  CLEAR_THREAT_CACHE: {
    ok: boolean;
    threatProviders: ThreatProviderStatus[];
  };
  SET_URLHAUS_AUTH_KEY: {
    ok: boolean;
    configured: boolean;
    threatProviders: ThreatProviderStatus[];
  };
  GET_DISMISSED_WARNINGS: {
    ok: boolean;
    dismissedWarnings: DismissedWarningEntry[];
  };
  DISMISS_WARNING_ORIGIN: {
    ok: boolean;
    dismissedWarnings: DismissedWarningEntry[];
  };
  RESTORE_WARNING_ORIGIN: {
    ok: boolean;
    dismissedWarnings: DismissedWarningEntry[];
  };
  CLEAR_DISMISSED_WARNINGS: {
    ok: boolean;
    dismissedWarnings: DismissedWarningEntry[];
  };
  GET_CUSTOM_BRANDS: {
    ok: boolean;
    customBrands: CustomBrandEntry[];
  };
  SAVE_CUSTOM_BRAND: {
    ok: boolean;
    customBrands: CustomBrandEntry[];
    error?: string;
  };
  TOGGLE_CUSTOM_BRAND: {
    ok: boolean;
    customBrands: CustomBrandEntry[];
    error?: string;
  };
  DELETE_CUSTOM_BRAND: {
    ok: boolean;
    customBrands: CustomBrandEntry[];
  };
  IMPORT_CUSTOM_BRANDS: {
    ok: boolean;
    customBrands: CustomBrandEntry[];
    addedCount: number;
    updatedCount: number;
    skippedCount: number;
    error?: string;
  };
  CLEAR_HISTORY: { ok: boolean };
  CLEAR_ALL_DATA: { ok: boolean };
  COLLECT_PAGE_SIGNALS: {
    ok: boolean;
    signals?: PageSignals;
    error?: string;
  };
  CONTENT_PAGE_READY: {
    ok: boolean;
    recorded: boolean;
    warningTriggered?: boolean;
    strictSubmitActive?: boolean;
    outboundLinkGuardEnabled?: boolean;
  };
  CONTENT_DOM_MUTATION: {
    ok: boolean;
    recorded: boolean;
    warningTriggered?: boolean;
    strictSubmitActive?: boolean;
    outboundLinkGuardEnabled?: boolean;
  };
  SHOW_RISK_WARNING: {
    ok: boolean;
    displayed: boolean;
  };
  OPEN_DASHBOARD_FOR_TAB: {
    ok: boolean;
  };
  PRE_SCAN_URL: {
    ok: boolean;
    assessment?: ExplainableAssessment;
    error?: string;
  };
  CHECK_OUTBOUND_LINK: {
    ok: boolean;
    enabled: boolean;
    shouldWarn: boolean;
    verdict: RiskVerdict;
    score: number | null;
    reason?: string;
  };
  CLEAR_DOWNLOAD_ALERTS: {
    ok: boolean;
  };
}

const VALID_MESSAGE_TYPES = new Set<ExtensionMessage['type']>([
  'PING',
  'SCAN_ACTIVE_TAB',
  'GET_TAB_ASSESSMENT',
  'GET_DASHBOARD_STATE',
  'UPDATE_SETTINGS',
  'UPDATE_USER_RULES',
  'REPLACE_USER_RULES',
  'IMPORT_AUDIT_LOG',
  'REFRESH_THREAT_FEEDS',
  'CLEAR_THREAT_CACHE',
  'SET_URLHAUS_AUTH_KEY',
  'GET_DISMISSED_WARNINGS',
  'DISMISS_WARNING_ORIGIN',
  'RESTORE_WARNING_ORIGIN',
  'CLEAR_DISMISSED_WARNINGS',
  'GET_CUSTOM_BRANDS',
  'SAVE_CUSTOM_BRAND',
  'TOGGLE_CUSTOM_BRAND',
  'DELETE_CUSTOM_BRAND',
  'IMPORT_CUSTOM_BRANDS',
  'CLEAR_HISTORY',
  'CLEAR_ALL_DATA',
  'COLLECT_PAGE_SIGNALS',
  'CONTENT_PAGE_READY',
  'CONTENT_DOM_MUTATION',
  'SHOW_RISK_WARNING',
  'OPEN_DASHBOARD_FOR_TAB',
  'PRE_SCAN_URL',
  'CHECK_OUTBOUND_LINK',
  'CLEAR_DOWNLOAD_ALERTS',
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isValidPageSignals(value: unknown): value is PageSignals {
  if (!isPlainObject(value)) {
    return false;
  }
  return (
    typeof value.origin === 'string' &&
    (value.protocol === 'https' || value.protocol === 'http' || value.protocol === 'other') &&
    typeof value.collectedAt === 'number' &&
    Number.isFinite(value.collectedAt) &&
    typeof value.formCount === 'number' &&
    typeof value.hasPasswordInput === 'boolean' &&
    typeof value.externalFormActionCount === 'number' &&
    typeof value.iframeCount === 'number' &&
    typeof value.hiddenIframeCount === 'number' &&
    typeof value.externalLinkCount === 'number' &&
    typeof value.totalLinkCount === 'number'
  );
}

export function isExtensionMessage(value: unknown): value is ExtensionMessage {
  if (!isPlainObject(value)) {
    return false;
  }
  if (typeof value.type !== 'string' || !VALID_MESSAGE_TYPES.has(value.type as ExtensionMessage['type'])) {
    return false;
  }

  const payload = value.payload;
  switch (value.type) {
    case 'GET_TAB_ASSESSMENT':
      return isPlainObject(payload) && typeof payload.tabId === 'number' && Number.isFinite(payload.tabId);
    case 'UPDATE_SETTINGS':
      return isPlainObject(payload) && isPlainObject(payload.patch);
    case 'UPDATE_USER_RULES':
      return (
        isPlainObject(payload) &&
        (payload.action === 'add' || payload.action === 'remove') &&
        (payload.list === 'allowlist' || payload.list === 'blocklist') &&
        typeof payload.domain === 'string'
      );
    case 'REPLACE_USER_RULES':
      return (
        isPlainObject(payload) &&
        isPlainObject(payload.rules) &&
        (payload.mode === 'merge' || payload.mode === 'replace')
      );
    case 'IMPORT_AUDIT_LOG':
      return isPlainObject(payload) && Array.isArray(payload.records);
    case 'SET_URLHAUS_AUTH_KEY':
      return isPlainObject(payload) && typeof payload.authKey === 'string';
    case 'DISMISS_WARNING_ORIGIN':
    case 'RESTORE_WARNING_ORIGIN':
      return isPlainObject(payload) && typeof payload.origin === 'string';
    case 'SAVE_CUSTOM_BRAND':
      return (
        isPlainObject(payload) &&
        typeof payload.brandName === 'string' &&
        typeof payload.officialDomain === 'string'
      );
    case 'TOGGLE_CUSTOM_BRAND':
      return (
        isPlainObject(payload) &&
        typeof payload.id === 'string' &&
        typeof payload.enabled === 'boolean'
      );
    case 'DELETE_CUSTOM_BRAND':
      return isPlainObject(payload) && typeof payload.id === 'string';
    case 'IMPORT_CUSTOM_BRANDS':
      return (
        isPlainObject(payload) &&
        Array.isArray(payload.brands) &&
        (payload.mode === 'merge' || payload.mode === 'replace')
      );
    case 'CONTENT_PAGE_READY':
    case 'CONTENT_DOM_MUTATION':
      return isPlainObject(payload) && isValidPageSignals(payload.signals);
    case 'SHOW_RISK_WARNING':
      return (
        isPlainObject(payload) &&
        typeof payload.assessmentId === 'string' &&
        typeof payload.hostname === 'string' &&
        typeof payload.reason === 'string'
      );
    case 'PRE_SCAN_URL':
      return isPlainObject(payload) && typeof payload.url === 'string';
    case 'CHECK_OUTBOUND_LINK':
      return isPlainObject(payload) && typeof payload.url === 'string';
    default:
      return payload === undefined || isPlainObject(payload);
  }
}

export async function sendRuntimeMessage<T extends ExtensionMessage['type']>(
  message: Extract<ExtensionMessage, { type: T }>,
): Promise<MessageResponseMap[T]> {
  return chrome.runtime.sendMessage(message) as Promise<MessageResponseMap[T]>;
}
