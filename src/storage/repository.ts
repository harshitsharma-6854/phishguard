import { computeAuditFingerprint } from '@/portability/auditLogPortability';
import { mergeUserRules } from '@/portability/rulesPortability';
import {
  type CustomBrandDraft,
  MAX_CUSTOM_BRANDS,
  validateCustomBrandDraft,
} from '@/analysis/brand/customBrands';
import { DEFAULT_SETTINGS, DEFAULT_USER_RULES } from '@/shared/constants';
import type {
  CustomBrandEntry,
  DismissedWarningEntry,
  DownloadRiskRecord,
  ExplainableAssessment,
  ExtensionSettings,
  ScanHistoryEntry,
  UserRuleLists,
} from '@/shared/types';
import { isInspectableUrl, normalizeDomainInput, parseUrlSafely } from '@/shared/urlUtils';
import type { StorageAreaAdapter } from './storageAdapter';

export const STORAGE_KEYS = {
  SCHEMA_VERSION: 'phishguard:schemaVersion',
  SETTINGS: 'phishguard:settings',
  RULES: 'phishguard:rules',
  HISTORY: 'phishguard:history',
  TAB_CACHE: 'phishguard:tabCache',
  DISMISSED_WARNINGS: 'phishguard:dismissedWarnings',
  CUSTOM_BRANDS: 'phishguard:customBrands',
  PROVIDER_SECRETS: 'phishguard:providerSecrets',
  DOWNLOAD_ALERTS: 'phishguard:downloadAlerts',
} as const;

export const CURRENT_SCHEMA_VERSION = 1;

type TabAssessmentMap = Record<string, ExplainableAssessment>;

interface ProviderSecretsMap {
  urlhausAuthKey?: string;
}

export class PhishGuardRepository {
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(private readonly adapter: StorageAreaAdapter) {}

  private enqueueWrite<T>(task: () => Promise<T>): Promise<T> {
    const run = this.writeQueue.then(task);
    this.writeQueue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  getStorageAdapter(): StorageAreaAdapter {
    return this.adapter;
  }

  async initialize(): Promise<void> {
    const version = await this.adapter.get<unknown>(STORAGE_KEYS.SCHEMA_VERSION);
    if (
      typeof version !== 'number' ||
      !Number.isFinite(version) ||
      version < CURRENT_SCHEMA_VERSION
    ) {
      await this.adapter.set(STORAGE_KEYS.SCHEMA_VERSION, CURRENT_SCHEMA_VERSION);
    }

    const settings = await this.adapter.get<ExtensionSettings>(STORAGE_KEYS.SETTINGS);
    if (!settings) {
      await this.adapter.set(STORAGE_KEYS.SETTINGS, {
        ...DEFAULT_SETTINGS,
        enabledThreatProviders: { ...DEFAULT_SETTINGS.enabledThreatProviders },
      });
    }

    const rules = await this.adapter.get<UserRuleLists>(STORAGE_KEYS.RULES);
    if (!rules) {
      await this.adapter.set(STORAGE_KEYS.RULES, {
        allowlist: [...DEFAULT_USER_RULES.allowlist],
        blocklist: [...DEFAULT_USER_RULES.blocklist],
      });
    }

    const history = await this.adapter.get<ScanHistoryEntry[]>(STORAGE_KEYS.HISTORY);
    if (!history) {
      await this.adapter.set(STORAGE_KEYS.HISTORY, []);
    }

    const dismissed = await this.adapter.get<DismissedWarningEntry[]>(
      STORAGE_KEYS.DISMISSED_WARNINGS,
    );
    if (!dismissed) {
      await this.adapter.set(STORAGE_KEYS.DISMISSED_WARNINGS, []);
    }

    const customBrands = await this.adapter.get<CustomBrandEntry[]>(
      STORAGE_KEYS.CUSTOM_BRANDS,
    );
    if (!customBrands) {
      await this.adapter.set(STORAGE_KEYS.CUSTOM_BRANDS, []);
    }
  }

  async getSettings(): Promise<ExtensionSettings> {
    const stored = await this.adapter.get<Partial<ExtensionSettings>>(STORAGE_KEYS.SETTINGS);
    return {
      ...DEFAULT_SETTINGS,
      ...stored,
      enabledThreatProviders: {
        ...DEFAULT_SETTINGS.enabledThreatProviders,
        ...stored?.enabledThreatProviders,
      },
      maxHistoryEntries: clampHistoryLimit(
        stored?.maxHistoryEntries ?? DEFAULT_SETTINGS.maxHistoryEntries,
      ),
    };
  }

  async updateSettings(patch: Partial<ExtensionSettings>): Promise<ExtensionSettings> {
    return this.enqueueWrite(async () => {
      const current = await this.getSettings();
      const next: ExtensionSettings = {
        ...current,
        ...patch,
        enabledThreatProviders: {
          ...current.enabledThreatProviders,
          ...patch.enabledThreatProviders,
        },
        maxHistoryEntries: clampHistoryLimit(
          patch.maxHistoryEntries ?? current.maxHistoryEntries,
        ),
      };
      await this.adapter.set(STORAGE_KEYS.SETTINGS, next);

      if (next.maxHistoryEntries < current.maxHistoryEntries) {
        const history = await this.getHistory();
        if (history.length > next.maxHistoryEntries) {
          await this.adapter.set(
            STORAGE_KEYS.HISTORY,
            history.slice(0, next.maxHistoryEntries),
          );
        }
      }

      return next;
    });
  }

  async getRules(): Promise<UserRuleLists> {
    const stored = await this.adapter.get<Partial<UserRuleLists>>(STORAGE_KEYS.RULES);
    return {
      allowlist: Array.isArray(stored?.allowlist)
        ? stored.allowlist.filter((item): item is string => typeof item === 'string' && Boolean(item.trim()))
        : [],
      blocklist: Array.isArray(stored?.blocklist)
        ? stored.blocklist.filter((item): item is string => typeof item === 'string' && Boolean(item.trim()))
        : [],
    };
  }

  async addDomainRule(
    list: keyof UserRuleLists,
    rawDomain: string,
  ): Promise<{ rules: UserRuleLists; error?: string }> {
    const normalized = normalizeDomainInput(rawDomain);
    if (!normalized) {
      return {
        rules: await this.getRules(),
        error: 'Enter a valid domain name (for example, example.com).',
      };
    }

    const current = await this.getRules();
    const otherList: keyof UserRuleLists = list === 'allowlist' ? 'blocklist' : 'allowlist';

    const next: UserRuleLists = {
      allowlist: [...current.allowlist],
      blocklist: [...current.blocklist],
    };

    next[otherList] = next[otherList].filter((item) => item !== normalized);
    if (!next[list].includes(normalized)) {
      next[list].unshift(normalized);
    }

    await this.adapter.set(STORAGE_KEYS.RULES, next);
    return { rules: next };
  }

  async removeDomainRule(
    list: keyof UserRuleLists,
    rawDomain: string,
  ): Promise<UserRuleLists> {
    const normalized = normalizeDomainInput(rawDomain) ?? rawDomain.trim().toLowerCase();
    const current = await this.getRules();
    const next: UserRuleLists = {
      ...current,
      [list]: current[list].filter((item) => item !== normalized),
    };
    await this.adapter.set(STORAGE_KEYS.RULES, next);
    return next;
  }

  async importRules(
    imported: UserRuleLists,
    mode: 'merge' | 'replace',
  ): Promise<{ rules: UserRuleLists; addedCount: number }> {
    if (mode === 'replace') {
      const sanitized = mergeUserRules(
        { allowlist: [], blocklist: [] },
        imported,
      );
      await this.adapter.set(STORAGE_KEYS.RULES, sanitized.merged);
      return { rules: sanitized.merged, addedCount: sanitized.addedCount };
    }

    const current = await this.getRules();
    const { merged, addedCount } = mergeUserRules(current, imported);
    await this.adapter.set(STORAGE_KEYS.RULES, merged);
    return { rules: merged, addedCount };
  }

  async getHistory(): Promise<ScanHistoryEntry[]> {
    const history = await this.adapter.get<unknown>(STORAGE_KEYS.HISTORY);
    if (!Array.isArray(history)) {
      return [];
    }
    return history.filter(
      (entry): entry is ScanHistoryEntry =>
        typeof entry === 'object' &&
        entry !== null &&
        typeof (entry as ScanHistoryEntry).id === 'string' &&
        typeof (entry as ScanHistoryEntry).url === 'string' &&
        typeof (entry as ScanHistoryEntry).evaluatedAt === 'number',
    );
  }

  async recordAssessment(assessment: ExplainableAssessment): Promise<void> {
    return this.enqueueWrite(async () => {
      const settings = await this.getSettings();
      const history = await this.getHistory();

      const canCoalesce = (entry: ScanHistoryEntry): boolean => {
        if (
          typeof assessment.tabId !== 'number' ||
          entry.tabId !== assessment.tabId ||
          entry.importedHistorical ||
          entry.url !== assessment.url
        ) {
          return false;
        }
        const elapsedMs = Math.abs(assessment.evaluatedAt - entry.evaluatedAt);
        const sameVisitHydration = elapsedMs < 15_000;
        const sameVerdictAndScore =
          elapsedMs < 120_000 &&
          entry.verdict === assessment.verdict &&
          entry.score === assessment.score;
        const upgradingPreDomScan =
          elapsedMs < 120_000 &&
          entry.pageSignals === null &&
          assessment.pageSignals !== null;
        return sameVisitHydration || sameVerdictAndScore || upgradingPreDomScan;
      };

      const dedupedHistory = history.filter(
        (entry, index) => !(index < 4 && canCoalesce(entry)),
      );
      const updated = [assessment, ...dedupedHistory].slice(0, settings.maxHistoryEntries);
      await this.adapter.set(STORAGE_KEYS.HISTORY, updated);

      if (typeof assessment.tabId === 'number') {
        await this.setTabAssessment(assessment.tabId, assessment);
      }
    });
  }

  async importHistoricalAssessments(
    records: ScanHistoryEntry[],
  ): Promise<{
    history: ScanHistoryEntry[];
    importedCount: number;
    skippedDuplicateCount: number;
  }> {
    const settings = await this.getSettings();
    const existing = await this.getHistory();
    const seenIds = new Set(existing.map((r) => r.id));
    const seenFingerprints = new Set(
      existing.map((r) => computeAuditFingerprint(r)),
    );

    const accepted: ScanHistoryEntry[] = [];
    let skippedDuplicateCount = 0;

    for (const record of records) {
      const fp = computeAuditFingerprint(record);
      if (seenIds.has(record.id) || seenFingerprints.has(fp)) {
        skippedDuplicateCount += 1;
        continue;
      }
      seenIds.add(record.id);
      seenFingerprints.add(fp);
      accepted.push({
        ...record,
        tabId: undefined,
        importedHistorical: true,
      });
    }

    const combined = [...existing, ...accepted]
      .sort((a, b) => b.evaluatedAt - a.evaluatedAt)
      .slice(0, Math.max(settings.maxHistoryEntries, 200));

    await this.adapter.set(STORAGE_KEYS.HISTORY, combined);
    return {
      history: combined,
      importedCount: accepted.length,
      skippedDuplicateCount,
    };
  }

  async getTabAssessment(tabId: number): Promise<ExplainableAssessment | null> {
    const cache = await this.adapter.get<TabAssessmentMap>(STORAGE_KEYS.TAB_CACHE);
    return cache?.[String(tabId)] ?? null;
  }

  async setTabAssessment(tabId: number, assessment: ExplainableAssessment): Promise<void> {
    const cache = (await this.adapter.get<TabAssessmentMap>(STORAGE_KEYS.TAB_CACHE)) ?? {};
    const nextCache: TabAssessmentMap = {
      ...cache,
      [String(tabId)]: assessment,
    };
    await this.adapter.set(STORAGE_KEYS.TAB_CACHE, nextCache);
  }

  async clearTabAssessment(tabId: number): Promise<void> {
    const cache = await this.adapter.get<TabAssessmentMap>(STORAGE_KEYS.TAB_CACHE);
    if (!cache || !(String(tabId) in cache)) {
      return;
    }
    const nextCache = { ...cache };
    delete nextCache[String(tabId)];
    await this.adapter.set(STORAGE_KEYS.TAB_CACHE, nextCache);
  }

  async clearHistory(): Promise<void> {
    await this.adapter.set(STORAGE_KEYS.HISTORY, []);
    await this.adapter.remove(STORAGE_KEYS.TAB_CACHE);
  }

  // Warning-dismissal management (strictly normalized origins, separate from allowlist/blocklist)
  async getDismissedWarnings(): Promise<DismissedWarningEntry[]> {
    const stored = await this.adapter.get<unknown>(STORAGE_KEYS.DISMISSED_WARNINGS);
    if (!Array.isArray(stored)) {
      return [];
    }
    return stored.filter(
      (entry): entry is DismissedWarningEntry =>
        typeof entry === 'object' &&
        entry !== null &&
        typeof (entry as DismissedWarningEntry).origin === 'string' &&
        typeof (entry as DismissedWarningEntry).dismissedAt === 'number',
    );
  }

  async isWarningDismissed(rawOriginOrUrl: string): Promise<boolean> {
    const origin = normalizeOrigin(rawOriginOrUrl);
    if (!origin) {
      return false;
    }
    const list = await this.getDismissedWarnings();
    return list.some((entry) => entry.origin === origin);
  }

  async dismissWarningOrigin(
    rawOriginOrUrl: string,
    now = Date.now(),
  ): Promise<DismissedWarningEntry[]> {
    const origin = normalizeOrigin(rawOriginOrUrl);
    const current = await this.getDismissedWarnings();
    if (!origin) {
      return current;
    }

    const filtered = current.filter((item) => item.origin !== origin);
    const next: DismissedWarningEntry[] = [
      { origin, dismissedAt: now },
      ...filtered,
    ].slice(0, 200);

    await this.adapter.set(STORAGE_KEYS.DISMISSED_WARNINGS, next);
    return next;
  }

  async restoreWarningOrigin(rawOriginOrUrl: string): Promise<DismissedWarningEntry[]> {
    const origin = normalizeOrigin(rawOriginOrUrl) ?? rawOriginOrUrl.trim().toLowerCase();
    const current = await this.getDismissedWarnings();
    const next = current.filter((item) => item.origin !== origin);
    await this.adapter.set(STORAGE_KEYS.DISMISSED_WARNINGS, next);
    return next;
  }

  async clearDismissedWarnings(): Promise<DismissedWarningEntry[]> {
    await this.adapter.set(STORAGE_KEYS.DISMISSED_WARNINGS, []);
    return [];
  }

  // Custom protected brand management
  async getCustomBrands(): Promise<CustomBrandEntry[]> {
    const stored = await this.adapter.get<unknown>(STORAGE_KEYS.CUSTOM_BRANDS);
    if (!Array.isArray(stored)) {
      return [];
    }
    return stored.filter(
      (entry): entry is CustomBrandEntry =>
        typeof entry === 'object' &&
        entry !== null &&
        typeof (entry as CustomBrandEntry).id === 'string' &&
        typeof (entry as CustomBrandEntry).brandName === 'string' &&
        typeof (entry as CustomBrandEntry).officialDomain === 'string' &&
        typeof (entry as CustomBrandEntry).enabled === 'boolean' &&
        Array.isArray((entry as CustomBrandEntry).commonVariants) &&
        Array.isArray((entry as CustomBrandEntry).aliases),
    );
  }

  async saveCustomBrand(
    draft: CustomBrandDraft,
    now = Date.now(),
  ): Promise<{ customBrands: CustomBrandEntry[]; error?: string }> {
    const existing = await this.getCustomBrands();
    const validation = validateCustomBrandDraft(draft, existing, now);
    if (!validation.valid || !validation.entry) {
      return { customBrands: existing, error: validation.error };
    }

    const entry = validation.entry;
    const next = existing.some((item) => item.id === entry.id)
      ? existing.map((item) => (item.id === entry.id ? entry : item))
      : [entry, ...existing];

    await this.adapter.set(STORAGE_KEYS.CUSTOM_BRANDS, next);
    return { customBrands: next };
  }

  async toggleCustomBrand(
    id: string,
    enabled: boolean,
    now = Date.now(),
  ): Promise<{ customBrands: CustomBrandEntry[]; error?: string }> {
    const existing = await this.getCustomBrands();
    const target = existing.find((item) => item.id === id);
    if (!target) {
      return { customBrands: existing, error: 'Custom brand not found.' };
    }

    const next = existing.map((item) =>
      item.id === id ? { ...item, enabled, updatedAt: now } : item,
    );
    await this.adapter.set(STORAGE_KEYS.CUSTOM_BRANDS, next);
    return { customBrands: next };
  }

  async deleteCustomBrand(id: string): Promise<CustomBrandEntry[]> {
    const existing = await this.getCustomBrands();
    const next = existing.filter((item) => item.id !== id);
    await this.adapter.set(STORAGE_KEYS.CUSTOM_BRANDS, next);
    return next;
  }

  async importCustomBrands(
    imported: CustomBrandEntry[],
    mode: 'merge' | 'replace',
    now = Date.now(),
  ): Promise<{
    customBrands: CustomBrandEntry[];
    addedCount: number;
    updatedCount: number;
    skippedCount: number;
  }> {
    if (mode === 'replace') {
      const next: CustomBrandEntry[] = [];
      let skippedCount = 0;
      for (const candidate of imported) {
        const result = validateCustomBrandDraft(candidate, next, now);
        if (result.valid && result.entry) {
          next.push(result.entry);
        } else {
          skippedCount += 1;
        }
      }
      await this.adapter.set(STORAGE_KEYS.CUSTOM_BRANDS, next);
      return {
        customBrands: next,
        addedCount: next.length,
        updatedCount: 0,
        skippedCount,
      };
    }

    const working = [...(await this.getCustomBrands())];
    let addedCount = 0;
    let updatedCount = 0;
    let skippedCount = 0;

    for (const candidate of imported) {
      const existingMatch = working.find(
        (item) =>
          item.officialDomain === candidate.officialDomain ||
          item.brandName.toLowerCase() === candidate.brandName.toLowerCase(),
      );

      if (existingMatch) {
        const mergedDraft: CustomBrandDraft = {
          id: existingMatch.id,
          brandName: candidate.brandName,
          officialDomain: candidate.officialDomain,
          commonVariants: Array.from(
            new Set([...existingMatch.commonVariants, ...candidate.commonVariants]),
          ).slice(0, 10),
          aliases: Array.from(
            new Set([...existingMatch.aliases, ...candidate.aliases]),
          ).slice(0, 10),
          description: candidate.description ?? existingMatch.description,
          enabled: candidate.enabled,
        };
        const result = validateCustomBrandDraft(mergedDraft, working, now);
        if (result.valid && result.entry) {
          const idx = working.findIndex((item) => item.id === existingMatch.id);
          working[idx] = result.entry;
          updatedCount += 1;
        } else {
          skippedCount += 1;
        }
        continue;
      }

      if (working.length >= MAX_CUSTOM_BRANDS) {
        skippedCount += 1;
        continue;
      }

      const result = validateCustomBrandDraft(
        {
          brandName: candidate.brandName,
          officialDomain: candidate.officialDomain,
          commonVariants: candidate.commonVariants,
          aliases: candidate.aliases,
          description: candidate.description,
          enabled: candidate.enabled,
        },
        working,
        now,
      );
      if (result.valid && result.entry) {
        working.push(result.entry);
        addedCount += 1;
      } else {
        skippedCount += 1;
      }
    }

    await this.adapter.set(STORAGE_KEYS.CUSTOM_BRANDS, working);
    return { customBrands: working, addedCount, updatedCount, skippedCount };
  }

  // Provider secret storage (never exported or returned to UI as plaintext)
  async getUrlhausAuthKey(): Promise<string | null> {
    const secrets = await this.adapter.get<ProviderSecretsMap>(
      STORAGE_KEYS.PROVIDER_SECRETS,
    );
    const key = secrets?.urlhausAuthKey?.trim();
    return key ? key : null;
  }

  async setUrlhausAuthKey(rawKey: string): Promise<boolean> {
    const trimmed = rawKey.trim();
    const current =
      (await this.adapter.get<ProviderSecretsMap>(STORAGE_KEYS.PROVIDER_SECRETS)) ??
      {};
    if (!trimmed) {
      const next = { ...current };
      delete next.urlhausAuthKey;
      await this.adapter.set(STORAGE_KEYS.PROVIDER_SECRETS, next);
      return false;
    }
    await this.adapter.set(STORAGE_KEYS.PROVIDER_SECRETS, {
      ...current,
      urlhausAuthKey: trimmed,
    });
    return true;
  }

  async getDownloadAlerts(): Promise<DownloadRiskRecord[]> {
    const raw = await this.adapter.get<unknown>(STORAGE_KEYS.DOWNLOAD_ALERTS);
    if (!Array.isArray(raw)) {
      return [];
    }
    return raw.filter(
      (item): item is DownloadRiskRecord =>
        typeof item === 'object' &&
        item !== null &&
        typeof (item as DownloadRiskRecord).id === 'string' &&
        typeof (item as DownloadRiskRecord).filename === 'string' &&
        typeof (item as DownloadRiskRecord).evaluatedAt === 'number',
    );
  }

  async recordDownloadAlert(record: DownloadRiskRecord): Promise<DownloadRiskRecord[]> {
    return this.enqueueWrite(async () => {
      const existing = await this.getDownloadAlerts();
      const updated = [record, ...existing].slice(0, 25);
      await this.adapter.set(STORAGE_KEYS.DOWNLOAD_ALERTS, updated);
      return updated;
    });
  }

  async clearDownloadAlerts(): Promise<void> {
    await this.adapter.set(STORAGE_KEYS.DOWNLOAD_ALERTS, []);
  }

  async clearAllData(): Promise<void> {
    await this.adapter.clear();
    await this.initialize();
  }
}

export function normalizeOrigin(rawOriginOrUrl: string): string | null {
  if (!rawOriginOrUrl || !isInspectableUrl(rawOriginOrUrl)) {
    return null;
  }
  const parsed = parseUrlSafely(rawOriginOrUrl);
  return parsed ? parsed.origin.toLowerCase() : null;
}

function clampHistoryLimit(value: number): number {
  if (!Number.isFinite(value)) {
    return DEFAULT_SETTINGS.maxHistoryEntries;
  }
  return Math.min(200, Math.max(5, Math.round(value)));
}
