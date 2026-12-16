import type { ThreatProviderStatus } from '@/shared/types';
import type { PhishGuardRepository } from '@/storage/repository';
import type {
  ThreatIntelProvider,
  ThreatLookupRequest,
  ThreatLookupResult,
} from '../provider';
import { ThreatFeedCacheStore } from './feedCache';
import { parseOpenPhishFeed } from './feedParser';
import { computeProviderHealthState } from './providerHealth';
import { matchAgainstCachedFeed } from './threatIntelMatcher';

export const OPENPHISH_FEED_URL = 'https://openphish.com/feed.txt';
export const OPENPHISH_DOCS_URL = 'https://openphish.com/phishing_feeds.html';

const TWELVE_HOURS_MS = 12 * 60 * 60 * 1000;
const FORTY_EIGHT_HOURS_MS = 48 * 60 * 60 * 1000;
const DEFAULT_MAX_BYTES = 5 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 8000;

export interface OpenPhishAdapterOptions {
  repository: PhishGuardRepository;
  cacheStore: ThreatFeedCacheStore;
  fetchFn?: typeof fetch;
  nowFn?: () => number;
  timeoutMs?: number;
  maxBytes?: number;
  retryDelayMs?: number;
  staleAfterMs?: number;
  expiresAfterMs?: number;
  permissionCheckFn?: () => Promise<boolean>;
}

/**
 * OpenPhish Community Feed adapter.
 * Downloads the public plain-text feed locally on user-initiated refresh and
 * evaluates visited URLs strictly against the local cache (no browsed URLs
 * are ever transmitted to OpenPhish). Non-commercial community use only.
 */
export class OpenPhishAdapter implements ThreatIntelProvider {
  readonly id = 'openphish-community';
  readonly name = 'OpenPhish Community Feed';
  readonly requiresApiKey = false;
  readonly lifecycle = 'ready' as const;
  readonly privacyMode =
    'Local feed cache only (no browsed URLs or user data transmitted)';
  readonly description =
    'Community phishing URL feed (12h cadence, non-commercial use). Matched locally against cached indicators.';
  readonly documentationUrl = OPENPHISH_DOCS_URL;
  readonly usageRestriction = 'Non-commercial use only per OpenPhish terms';

  private readonly fetchFn: typeof fetch | undefined;
  private readonly nowFn: () => number;
  private readonly timeoutMs: number;
  private readonly maxBytes: number;
  private readonly retryDelayMs: number;
  private readonly staleAfterMs: number;
  private readonly expiresAfterMs: number;
  private readonly permissionCheckFn?: () => Promise<boolean>;
  private updating = false;
  private inFlightRefresh: Promise<ThreatProviderStatus> | null = null;

  constructor(private readonly options: OpenPhishAdapterOptions) {
    this.fetchFn =
      options.fetchFn ??
      (typeof fetch === 'function'
        ? (...args: Parameters<typeof fetch>) => globalThis.fetch(...args)
        : undefined);
    this.nowFn = options.nowFn ?? (() => Date.now());
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
    this.retryDelayMs = options.retryDelayMs ?? 250;
    this.staleAfterMs = options.staleAfterMs ?? TWELVE_HOURS_MS;
    this.expiresAfterMs = options.expiresAfterMs ?? FORTY_EIGHT_HOURS_MS;
    this.permissionCheckFn = options.permissionCheckFn;
  }

  private async isEnabledByUser(): Promise<{
    optedIn: boolean;
    enabled: boolean;
  }> {
    const settings = await this.options.repository.getSettings();
    return {
      optedIn: settings.externalThreatIntelOptIn,
      enabled: settings.enabledThreatProviders?.openphish ?? true,
    };
  }

  async isConfigured(): Promise<boolean> {
    const { optedIn, enabled } = await this.isEnabledByUser();
    return optedIn && enabled;
  }

  async getStatus(): Promise<ThreatProviderStatus> {
    const now = this.nowFn();
    const { optedIn, enabled } = await this.isEnabledByUser();
    const snapshot = await this.options.cacheStore.getSnapshot(this.id);
    const freshness = this.options.cacheStore.getFreshness(snapshot, now);
    const healthState = computeProviderHealthState({
      optedIn,
      providerEnabled: enabled,
      requiresApiKey: false,
      hasApiKey: true,
      updating: this.updating,
      freshness,
      lastError: snapshot.lastError,
      rateLimitedUntil: snapshot.rateLimitedUntil,
      now,
    });

    return {
      id: this.id,
      name: this.name,
      lifecycle: optedIn && enabled ? 'ready' : 'disabled',
      requiresApiKey: false,
      configured: optedIn && enabled,
      enabled: optedIn && enabled,
      privacyMode: this.privacyMode,
      description: this.description,
      healthState,
      lastSuccessfulUpdate: snapshot.lastSuccessfulUpdate,
      lastAttemptedUpdate: snapshot.lastAttemptedUpdate,
      feedFreshness: freshness,
      cachedIndicatorCount: snapshot.indicators.length,
      lastRefreshOutcome: snapshot.lastRefreshOutcome,
      lastError: snapshot.lastError,
      rateLimitedUntil: snapshot.rateLimitedUntil,
      documentationUrl: this.documentationUrl,
      usageRestriction: this.usageRestriction,
    };
  }

  async clearCache(): Promise<void> {
    await this.options.cacheStore.clearProvider(this.id);
  }

  async refresh(force = false): Promise<ThreatProviderStatus> {
    if (this.inFlightRefresh) {
      return this.inFlightRefresh;
    }
    const run = this.executeRefresh(force).finally(() => {
      this.inFlightRefresh = null;
    });
    this.inFlightRefresh = run;
    return run;
  }

  private async executeRefresh(force: boolean): Promise<ThreatProviderStatus> {
    const now = this.nowFn();
    const { optedIn, enabled } = await this.isEnabledByUser();
    if (!optedIn || !enabled) {
      return this.getStatus();
    }

    const existing = await this.options.cacheStore.getSnapshot(this.id);
    if (
      existing.rateLimitedUntil !== null &&
      now < existing.rateLimitedUntil &&
      !force
    ) {
      return this.getStatus();
    }

    if (this.permissionCheckFn) {
      const granted = await this.permissionCheckFn();
      if (!granted) {
        await this.options.cacheStore.recordFailure(
          this.id,
          'Optional host permission for openphish.com was not granted.',
          { now },
        );
        return this.getStatus();
      }
    }

    if (!this.fetchFn) {
      await this.options.cacheStore.recordFailure(
        this.id,
        'Fetch API unavailable in runtime.',
        { now },
      );
      return this.getStatus();
    }

    this.updating = true;
    try {
      const rawText = await this.fetchFeedWithRetry();
      const parsed = parseOpenPhishFeed(rawText);

      if (!parsed.valid) {
        await this.options.cacheStore.recordFailure(
          this.id,
          parsed.error ?? 'Malformed OpenPhish feed rejected; existing cache retained.',
          { now },
        );
        return this.getStatus();
      }

      await this.options.cacheStore.saveValidFeed(this.id, parsed.indicators, {
        staleAfterMs: this.staleAfterMs,
        expiresAfterMs: this.expiresAfterMs,
        now,
        outcomeNote: `Updated ${parsed.indicators.length} URL(s) (${parsed.duplicateCount} duplicate, ${parsed.invalidCount} invalid skipped).`,
      });
      return this.getStatus();
    } catch (error) {
      const rateLimitMatch =
        error instanceof RateLimitError ? error.retryAfterMs : null;
      const message =
        error instanceof Error ? error.message : 'OpenPhish feed refresh failed.';
      await this.options.cacheStore.recordFailure(this.id, message, {
        now,
        rateLimitedUntil: rateLimitMatch ? now + rateLimitMatch : undefined,
      });
      return this.getStatus();
    } finally {
      this.updating = false;
    }
  }

  private async fetchFeedWithRetry(): Promise<string> {
    let lastError: unknown;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        return await this.fetchFeedOnce();
      } catch (error) {
        lastError = error;
        if (
          error instanceof RateLimitError ||
          error instanceof NonRetryableFeedError ||
          attempt === 1
        ) {
          throw error;
        }
        if (this.retryDelayMs > 0) {
          await new Promise((resolve) => setTimeout(resolve, this.retryDelayMs));
        }
      }
    }
    throw lastError;
  }

  private async fetchFeedOnce(): Promise<string> {
    if (!this.fetchFn) {
      throw new NonRetryableFeedError('Fetch unavailable.');
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await this.fetchFn(OPENPHISH_FEED_URL, {
        method: 'GET',
        headers: { Accept: 'text/plain' },
        signal: controller.signal,
      });

      if (response.status === 429) {
        const retryHeader = response.headers?.get?.('Retry-After');
        const parsedSec = retryHeader ? Number(retryHeader) : NaN;
        const retryAfterMs =
          Number.isFinite(parsedSec) && parsedSec > 0
            ? Math.min(3600_000, Math.max(60_000, parsedSec * 1000))
            : 15 * 60 * 1000;
        throw new RateLimitError(
          'OpenPhish rate limit (HTTP 429); backing off.',
          retryAfterMs,
        );
      }

      if (!response.ok) {
        if (response.status >= 400 && response.status < 500) {
          throw new NonRetryableFeedError(
            `OpenPhish returned HTTP ${response.status}.`,
          );
        }
        throw new Error(`OpenPhish returned HTTP ${response.status}.`);
      }

      const contentLengthHeader = response.headers?.get?.('Content-Length');
      if (contentLengthHeader) {
        const declaredBytes = Number(contentLengthHeader);
        if (Number.isFinite(declaredBytes) && declaredBytes > this.maxBytes) {
          throw new NonRetryableFeedError(
            'OpenPhish feed exceeds maximum allowed response size.',
          );
        }
      }

      const text = await readResponseTextWithLimit(response, this.maxBytes);
      return text;
    } catch (error) {
      if (error instanceof Error && error.name === 'AbortError') {
        throw new Error('OpenPhish feed request timed out.');
      }
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }

  async lookup(request: ThreatLookupRequest): Promise<ThreatLookupResult> {
    const now = this.nowFn();
    const { optedIn, enabled } = await this.isEnabledByUser();

    if (!optedIn || !enabled) {
      return {
        providerId: this.id,
        providerName: this.name,
        status: 'unconfigured',
        reputation: 'unavailable',
        matchType: 'none',
        freshness: 'empty',
        feedTimestamp: null,
        lookupTimestamp: now,
        signals: [],
        note: optedIn
          ? 'OpenPhish provider disabled by user settings.'
          : 'External threat intelligence opt-in is disabled.',
      };
    }

    const snapshot = await this.options.cacheStore.getSnapshot(this.id);
    const freshness = this.options.cacheStore.getFreshness(snapshot, now);

    if (freshness === 'empty' || freshness === 'expired') {
      return {
        providerId: this.id,
        providerName: this.name,
        status: snapshot.lastError ? 'error' : 'no_match',
        reputation: 'unavailable',
        matchType: 'none',
        freshness,
        feedTimestamp: snapshot.fetchedAt,
        lookupTimestamp: now,
        signals: [],
        note:
          freshness === 'empty'
            ? 'OpenPhish local cache is empty; refresh feed to enable local matching.'
            : 'OpenPhish local cache is expired; refresh required for current verification.',
      };
    }

    const match = matchAgainstCachedFeed(request, snapshot.indicators);
    const isStale = freshness === 'stale';

    if (match.matchType === 'exact_url' && match.indicator) {
      return {
        providerId: this.id,
        providerName: this.name,
        status: 'matched',
        reputation: isStale ? 'stale' : 'malicious',
        matchType: 'exact_url',
        freshness,
        feedTimestamp: snapshot.fetchedAt,
        lookupTimestamp: now,
        signals: [
          {
            id: 'threat-intel-openphish-url',
            moduleId: 'threat-intel',
            category: 'threat-intel',
            severity: isStale ? 'medium' : 'high',
            confidence: isStale ? 60 : 92,
            dedupeKey: 'threat-intel:url-reputation',
            weight: isStale ? 0.65 : 1,
            scoreImpact: isStale ? 58 : 92,
            title: isStale
              ? 'OpenPhish exact URL match (stale feed)'
              : 'Listed in OpenPhish Community Feed (exact URL)',
            explanation: isStale
              ? 'Visited URL matches a cached OpenPhish entry, though the local feed is stale and should be refreshed.'
              : 'Visited URL exactly matches an active phishing URL in the locally cached OpenPhish Community Feed.',
            evidence: {
              provider: this.name,
              matchType: 'exact_url',
              freshness,
              feedTimestamp: snapshot.fetchedAt ?? 0,
              matchedHost: match.indicator.hostname,
            },
          },
        ],
        note: isStale
          ? 'Exact URL matched in stale OpenPhish cache.'
          : 'Exact URL matched in fresh OpenPhish local cache.',
      };
    }

    if (match.matchType === 'domain' && match.indicator) {
      return {
        providerId: this.id,
        providerName: this.name,
        status: 'matched',
        reputation: isStale ? 'stale' : 'malicious',
        matchType: 'domain',
        freshness,
        feedTimestamp: snapshot.fetchedAt,
        lookupTimestamp: now,
        signals: [
          {
            id: 'threat-intel-openphish-domain',
            moduleId: 'threat-intel',
            category: 'threat-intel',
            severity: isStale ? 'low' : 'medium',
            confidence: isStale ? 45 : 70,
            dedupeKey: 'threat-intel:domain-reputation',
            weight: isStale ? 0.45 : 0.7,
            scoreImpact: isStale ? 35 : 58,
            title: isStale
              ? 'OpenPhish domain-level match (stale feed)'
              : 'Domain associated with OpenPhish phishing entry',
            explanation:
              'The registrable domain appears in the cached OpenPhish feed on a different path/subdomain (domain-level match, not an exact URL match).',
            evidence: {
              provider: this.name,
              matchType: 'domain',
              freshness,
              feedTimestamp: snapshot.fetchedAt ?? 0,
              matchedDomain: match.indicator.registrableDomain,
            },
          },
        ],
        note: 'Domain-level match in OpenPhish local cache (not exact URL).',
      };
    }

    return {
      providerId: this.id,
      providerName: this.name,
      status: 'no_match',
      reputation: isStale ? 'stale' : 'not_listed',
      matchType: 'none',
      freshness,
      feedTimestamp: snapshot.fetchedAt,
      lookupTimestamp: now,
      signals: [],
      note: isStale
        ? 'Not matched in stale OpenPhish local cache; refresh recommended.'
        : 'Not listed in locally cached OpenPhish Community Feed.',
    };
  }
}

class RateLimitError extends Error {
  constructor(
    message: string,
    readonly retryAfterMs: number,
  ) {
    super(message);
  }
}

class NonRetryableFeedError extends Error {}

async function readResponseTextWithLimit(
  response: Response,
  maxBytes: number,
): Promise<string> {
  if (response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let totalBytes = 0;
    const chunks: string[] = [];

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            await reader.cancel().catch(() => {});
            throw new NonRetryableFeedError(
              'OpenPhish feed exceeded maximum allowed payload size.',
            );
          }
          chunks.push(decoder.decode(value, { stream: true }));
        }
      }
      chunks.push(decoder.decode());
      return chunks.join('');
    } finally {
      reader.releaseLock();
    }
  }

  const text = await response.text();
  if (new TextEncoder().encode(text).length > maxBytes) {
    throw new NonRetryableFeedError(
      'OpenPhish feed exceeded maximum allowed payload size.',
    );
  }
  return text;
}
