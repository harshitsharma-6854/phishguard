import type { FeedFreshness } from '@/shared/types';
import { isInspectableUrl } from '@/shared/urlUtils';
import type { StorageAreaAdapter } from '@/storage/storageAdapter';
import type { ParsedFeedIndicator } from './feedParser';

export const THREAT_CACHE_STORAGE_KEY = 'phishguard:threatFeedCache';

export interface ThreatFeedSnapshot {
  providerId: string;
  indicators: ParsedFeedIndicator[];
  fetchedAt: number | null;
  staleAt: number | null;
  expiresAt: number | null;
  lastAttemptedUpdate: number | null;
  lastSuccessfulUpdate: number | null;
  lastRefreshOutcome: string | null;
  lastError: string | null;
  rateLimitedUntil: number | null;
}

type FeedCacheMap = Record<string, ThreatFeedSnapshot>;

export function createEmptySnapshot(providerId: string): ThreatFeedSnapshot {
  return {
    providerId,
    indicators: [],
    fetchedAt: null,
    staleAt: null,
    expiresAt: null,
    lastAttemptedUpdate: null,
    lastSuccessfulUpdate: null,
    lastRefreshOutcome: null,
    lastError: null,
    rateLimitedUntil: null,
  };
}

export class ThreatFeedCacheStore {
  constructor(private readonly adapter: StorageAreaAdapter) {}

  private async readMap(): Promise<FeedCacheMap> {
    const raw = await this.adapter.get<FeedCacheMap>(THREAT_CACHE_STORAGE_KEY);
    return raw && typeof raw === 'object' ? raw : {};
  }

  async getSnapshot(providerId: string): Promise<ThreatFeedSnapshot> {
    const map = await this.readMap();
    const raw = map[providerId];
    return sanitizeSnapshot(providerId, raw);
  }

  async saveValidFeed(
    providerId: string,
    indicators: ParsedFeedIndicator[],
    options: { staleAfterMs: number; expiresAfterMs: number; now?: number; outcomeNote?: string },
  ): Promise<ThreatFeedSnapshot> {
    const now = options.now ?? Date.now();
    const map = await this.readMap();
    const nextSnapshot: ThreatFeedSnapshot = {
      providerId,
      indicators,
      fetchedAt: now,
      staleAt: now + options.staleAfterMs,
      expiresAt: now + options.expiresAfterMs,
      lastAttemptedUpdate: now,
      lastSuccessfulUpdate: now,
      lastRefreshOutcome:
        options.outcomeNote ?? `Cached ${indicators.length} validated indicator(s).`,
      lastError: null,
      rateLimitedUntil: null,
    };

    await this.adapter.set(THREAT_CACHE_STORAGE_KEY, {
      ...map,
      [providerId]: nextSnapshot,
    });
    return nextSnapshot;
  }

  /**
   * Records a failed or rate-limited update while preserving any existing valid
   * indicators and timestamps (cache recovery safety).
   */
  async recordFailure(
    providerId: string,
    errorMessage: string,
    options: { now?: number; rateLimitedUntil?: number | null } = {},
  ): Promise<ThreatFeedSnapshot> {
    const now = options.now ?? Date.now();
    const map = await this.readMap();
    const existing = map[providerId] ?? createEmptySnapshot(providerId);

    const nextSnapshot: ThreatFeedSnapshot = {
      ...existing,
      lastAttemptedUpdate: now,
      lastRefreshOutcome: errorMessage,
      lastError: errorMessage,
      rateLimitedUntil:
        options.rateLimitedUntil !== undefined
          ? options.rateLimitedUntil
          : existing.rateLimitedUntil,
    };

    await this.adapter.set(THREAT_CACHE_STORAGE_KEY, {
      ...map,
      [providerId]: nextSnapshot,
    });
    return nextSnapshot;
  }

  getFreshness(snapshot: ThreatFeedSnapshot, now = Date.now()): FeedFreshness {
    if (!snapshot.fetchedAt || snapshot.indicators.length === 0) {
      return 'empty';
    }
    if (snapshot.expiresAt !== null && now >= snapshot.expiresAt) {
      return 'expired';
    }
    if (snapshot.staleAt !== null && now >= snapshot.staleAt) {
      return 'stale';
    }
    return 'fresh';
  }

  async clearProvider(providerId: string): Promise<void> {
    const map = await this.readMap();
    if (!(providerId in map)) {
      return;
    }
    const next = { ...map };
    delete next[providerId];
    await this.adapter.set(THREAT_CACHE_STORAGE_KEY, next);
  }

  async clearAll(): Promise<void> {
    await this.adapter.remove(THREAT_CACHE_STORAGE_KEY);
  }
}

function asNullableTimestamp(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null;
}

function sanitizeSnapshot(providerId: string, raw: unknown): ThreatFeedSnapshot {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return createEmptySnapshot(providerId);
  }
  const obj = raw as Record<string, unknown>;
  const rawIndicators = Array.isArray(obj.indicators) ? obj.indicators : [];
  const indicators: ParsedFeedIndicator[] = [];

  for (const item of rawIndicators) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      continue;
    }
    const ind = item as Record<string, unknown>;
    if (
      typeof ind.normalizedUrl === 'string' &&
      typeof ind.urlWithoutQuery === 'string' &&
      typeof ind.hostname === 'string' &&
      typeof ind.registrableDomain === 'string' &&
      isInspectableUrl(ind.normalizedUrl)
    ) {
      indicators.push({
        normalizedUrl: ind.normalizedUrl,
        urlWithoutQuery: ind.urlWithoutQuery,
        hostname: ind.hostname,
        registrableDomain: ind.registrableDomain,
        ...(typeof ind.threat === 'string' ? { threat: ind.threat } : {}),
        ...(typeof ind.referenceUrl === 'string' ? { referenceUrl: ind.referenceUrl } : {}),
      });
    }
  }

  return {
    providerId,
    indicators,
    fetchedAt: asNullableTimestamp(obj.fetchedAt),
    staleAt: asNullableTimestamp(obj.staleAt),
    expiresAt: asNullableTimestamp(obj.expiresAt),
    lastAttemptedUpdate: asNullableTimestamp(obj.lastAttemptedUpdate),
    lastSuccessfulUpdate: asNullableTimestamp(obj.lastSuccessfulUpdate),
    lastRefreshOutcome:
      typeof obj.lastRefreshOutcome === 'string' ? obj.lastRefreshOutcome : null,
    lastError: typeof obj.lastError === 'string' ? obj.lastError : null,
    rateLimitedUntil: asNullableTimestamp(obj.rateLimitedUntil),
  };
}
