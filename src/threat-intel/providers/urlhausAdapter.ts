import { isLoopbackAddress, parseDomainStructure } from '@/analysis/domain/publicSuffix';
import type { ThreatProviderStatus } from '@/shared/types';
import type { PhishGuardRepository } from '@/storage/repository';
import type {
  ThreatIntelProvider,
  ThreatLookupRequest,
  ThreatLookupResult,
} from '../provider';
import { ThreatFeedCacheStore } from './feedCache';
import { parseUrlhausHostResponse, parseUrlhausRecentJson } from './feedParser';
import { computeProviderHealthState } from './providerHealth';
import { matchAgainstCachedFeed } from './threatIntelMatcher';

export const URLHAUS_RECENT_API_URL = 'https://urlhaus-api.abuse.ch/v1/urls/recent/';
export const URLHAUS_HOST_API_URL = 'https://urlhaus-api.abuse.ch/v1/host/';
export const URLHAUS_DOCS_URL = 'https://urlhaus-api.abuse.ch/';

const FIVE_MINUTES_MS = 5 * 60 * 1000;
const ONE_HOUR_MS = 60 * 60 * 1000;
const SIX_HOURS_MS = 6 * 60 * 60 * 1000;
const DEFAULT_MAX_BYTES = 5 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 7000;

export interface UrlhausAdapterOptions {
  repository: PhishGuardRepository;
  cacheStore: ThreatFeedCacheStore;
  fetchFn?: typeof fetch;
  nowFn?: () => number;
  timeoutMs?: number;
  maxBytes?: number;
  retryDelayMs?: number;
  staleAfterMs?: number;
  expiresAfterMs?: number;
  allowLiveHostLookup?: boolean;
  permissionCheckFn?: () => Promise<boolean>;
}

/**
 * abuse.ch URLhaus adapter.
 * Requires a user-supplied free abuse.ch Auth-Key (https://auth.abuse.ch/).
 * Downloads recent malicious URLs locally on refresh and optionally checks
 * hostname-only reputation via POST /v1/host/ (never transmits full paths or
 * query parameters, and never embeds or exports the Auth-Key).
 */
export class UrlhausAdapter implements ThreatIntelProvider {
  readonly id = 'urlhaus-abusech';
  readonly name = 'abuse.ch URLhaus';
  readonly requiresApiKey = true;
  readonly lifecycle = 'ready' as const;
  readonly privacyMode =
    'User Auth-Key required; prefers local recent-feed cache, optional host-only lookup (never sends paths/queries)';
  readonly description =
    'Malware URL intelligence from abuse.ch URLhaus (5m refresh cadence, fair-use Auth-Key required).';
  readonly documentationUrl = URLHAUS_DOCS_URL;
  readonly usageRestriction =
    'Free abuse.ch Auth-Key required for non-commercial fair use; commercial use requires commercial subscription';

  private readonly fetchFn: typeof fetch | undefined;
  private readonly nowFn: () => number;
  private readonly timeoutMs: number;
  private readonly maxBytes: number;
  private readonly retryDelayMs: number;
  private readonly staleAfterMs: number;
  private readonly expiresAfterMs: number;
  private readonly allowLiveHostLookup: boolean;
  private readonly permissionCheckFn?: () => Promise<boolean>;
  private updating = false;
  private inFlightRefresh: Promise<ThreatProviderStatus> | null = null;

  constructor(private readonly options: UrlhausAdapterOptions) {
    this.fetchFn =
      options.fetchFn ??
      (typeof fetch === 'function'
        ? (...args: Parameters<typeof fetch>) => globalThis.fetch(...args)
        : undefined);
    this.nowFn = options.nowFn ?? (() => Date.now());
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
    this.retryDelayMs = options.retryDelayMs ?? 250;
    this.staleAfterMs = options.staleAfterMs ?? ONE_HOUR_MS;
    this.expiresAfterMs = options.expiresAfterMs ?? SIX_HOURS_MS;
    this.allowLiveHostLookup = options.allowLiveHostLookup ?? false;
    this.permissionCheckFn = options.permissionCheckFn;
  }

  private async getConfigState(): Promise<{
    optedIn: boolean;
    enabled: boolean;
    authKey: string | null;
  }> {
    const [settings, authKey] = await Promise.all([
      this.options.repository.getSettings(),
      this.options.repository.getUrlhausAuthKey(),
    ]);
    return {
      optedIn: settings.externalThreatIntelOptIn,
      enabled: settings.enabledThreatProviders?.urlhaus ?? false,
      authKey,
    };
  }

  async isConfigured(): Promise<boolean> {
    const { optedIn, enabled, authKey } = await this.getConfigState();
    return optedIn && enabled && Boolean(authKey);
  }

  async getStatus(): Promise<ThreatProviderStatus> {
    const now = this.nowFn();
    const { optedIn, enabled, authKey } = await this.getConfigState();
    const snapshot = await this.options.cacheStore.getSnapshot(this.id);
    const freshness = this.options.cacheStore.getFreshness(snapshot, now);
    const hasApiKey = Boolean(authKey);

    const healthState = computeProviderHealthState({
      optedIn,
      providerEnabled: enabled,
      requiresApiKey: true,
      hasApiKey,
      updating: this.updating,
      freshness,
      lastError: snapshot.lastError,
      rateLimitedUntil: snapshot.rateLimitedUntil,
      now,
    });

    return {
      id: this.id,
      name: this.name,
      lifecycle: optedIn && enabled ? (hasApiKey ? 'ready' : 'unconfigured') : 'disabled',
      requiresApiKey: true,
      configured: optedIn && enabled && hasApiKey,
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
    const { optedIn, enabled, authKey } = await this.getConfigState();
    if (!optedIn || !enabled || !authKey) {
      return this.getStatus();
    }

    const existing = await this.options.cacheStore.getSnapshot(this.id);
    if (existing.rateLimitedUntil !== null && now < existing.rateLimitedUntil && !force) {
      return this.getStatus();
    }

    // Respect URLhaus 5-minute minimum polling guidance unless forced after expiry
    if (
      !force &&
      existing.lastAttemptedUpdate !== null &&
      now - existing.lastAttemptedUpdate < FIVE_MINUTES_MS
    ) {
      return this.getStatus();
    }

    if (this.permissionCheckFn) {
      const granted = await this.permissionCheckFn();
      if (!granted) {
        await this.options.cacheStore.recordFailure(
          this.id,
          'Optional host permission for urlhaus-api.abuse.ch was not granted.',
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
      const payload = await this.fetchRecentWithRetry(authKey);
      const parsed = parseUrlhausRecentJson(payload);

      if (!parsed.valid) {
        await this.options.cacheStore.recordFailure(
          this.id,
          parsed.error ?? 'Malformed URLhaus feed rejected; existing cache retained.',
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
        error instanceof UrlhausRateLimitError ? error.retryAfterMs : null;
      const message =
        error instanceof Error ? error.message : 'URLhaus feed refresh failed.';
      await this.options.cacheStore.recordFailure(this.id, message, {
        now,
        rateLimitedUntil: rateLimitMatch ? now + rateLimitMatch : undefined,
      });
      return this.getStatus();
    } finally {
      this.updating = false;
    }
  }

  private async fetchRecentWithRetry(authKey: string): Promise<unknown> {
    let lastError: unknown;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        return await this.fetchRecentOnce(authKey);
      } catch (error) {
        lastError = error;
        if (
          error instanceof UrlhausRateLimitError ||
          error instanceof UrlhausNonRetryableError ||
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

  private async fetchRecentOnce(authKey: string): Promise<unknown> {
    if (!this.fetchFn) {
      throw new UrlhausNonRetryableError('Fetch unavailable.');
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await this.fetchFn(URLHAUS_RECENT_API_URL, {
        method: 'GET',
        headers: {
          Accept: 'application/json',
          'Auth-Key': authKey,
        },
        signal: controller.signal,
      });

      if (response.status === 429) {
        throw new UrlhausRateLimitError(
          'URLhaus rate limit (HTTP 429); backing off.',
          15 * 60 * 1000,
        );
      }
      if (response.status === 401 || response.status === 403) {
        throw new UrlhausNonRetryableError(
          'URLhaus rejected the configured Auth-Key (HTTP 401/403).',
        );
      }
      if (!response.ok) {
        if (response.status >= 400 && response.status < 500) {
          throw new UrlhausNonRetryableError(`URLhaus returned HTTP ${response.status}.`);
        }
        throw new Error(`URLhaus returned HTTP ${response.status}.`);
      }

      const contentLengthHeader = response.headers?.get?.('Content-Length');
      if (contentLengthHeader) {
        const declared = Number(contentLengthHeader);
        if (Number.isFinite(declared) && declared > this.maxBytes) {
          throw new UrlhausNonRetryableError(
            'URLhaus response exceeds maximum allowed size.',
          );
        }
      }

      const text = await readUrlhausTextWithLimit(response, this.maxBytes);
      return JSON.parse(text) as unknown;
    } catch (error) {
      if (error instanceof Error && error.name === 'AbortError') {
        throw new Error('URLhaus feed request timed out.');
      }
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }

  private async lookupHostLive(
    hostname: string,
    authKey: string,
  ): Promise<{ ok: boolean; listed: boolean; threat?: string; error?: string }> {
    if (!this.fetchFn) {
      return { ok: false, listed: false, error: 'Fetch unavailable.' };
    }

    const domain = parseDomainStructure(hostname);
    const queryHost = domain.registrableDomain || domain.normalizedHostname;
    if (!queryHost || isLoopbackAddress(queryHost)) {
      return { ok: true, listed: false };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const body = new URLSearchParams({ host: queryHost }).toString();
      const response = await this.fetchFn(URLHAUS_HOST_API_URL, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/x-www-form-urlencoded',
          'Auth-Key': authKey,
        },
        body,
        signal: controller.signal,
      });

      if (response.status === 429) {
        return { ok: false, listed: false, error: 'URLhaus API rate-limited (HTTP 429).' };
      }
      if (!response.ok) {
        return { ok: false, listed: false, error: `URLhaus HTTP ${response.status}.` };
      }

      const payload: unknown = await response.json();
      const parsed = parseUrlhausHostResponse(payload);
      if (!parsed.valid) {
        return { ok: false, listed: false, error: parsed.error ?? 'Invalid URLhaus response.' };
      }
      return {
        ok: true,
        listed: parsed.listed,
        threat: parsed.threat,
      };
    } catch (error) {
      return {
        ok: false,
        listed: false,
        error:
          error instanceof Error && error.name === 'AbortError'
            ? 'URLhaus host lookup timed out.'
            : 'URLhaus host lookup failed.',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async lookup(request: ThreatLookupRequest): Promise<ThreatLookupResult> {
    const now = this.nowFn();
    const { optedIn, enabled, authKey } = await this.getConfigState();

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
          ? 'URLhaus provider disabled by user settings.'
          : 'External threat intelligence opt-in is disabled.',
      };
    }

    if (!authKey) {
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
        note: 'URLhaus Auth-Key is not configured.',
      };
    }

    const snapshot = await this.options.cacheStore.getSnapshot(this.id);
    const freshness = this.options.cacheStore.getFreshness(snapshot, now);
    const isStale = freshness === 'stale';

    if (freshness === 'fresh' || freshness === 'stale') {
      const match = matchAgainstCachedFeed(request, snapshot.indicators);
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
              id: 'threat-intel-urlhaus-url',
              moduleId: 'threat-intel',
              category: 'threat-intel',
              severity: isStale ? 'medium' : 'high',
              confidence: isStale ? 62 : 94,
              dedupeKey: 'threat-intel:url-reputation',
              weight: isStale ? 0.65 : 1,
              scoreImpact: isStale ? 60 : 94,
              title: isStale
                ? 'URLhaus exact URL match (stale cache)'
                : 'Listed in abuse.ch URLhaus (exact URL)',
              explanation:
                'Visited URL matches a reported malware distribution URL in the locally cached URLhaus recent feed.',
              evidence: {
                provider: this.name,
                matchType: 'exact_url',
                freshness,
                feedTimestamp: snapshot.fetchedAt ?? 0,
                threat: match.indicator.threat ?? 'malware_url',
              },
            },
          ],
          note: isStale
            ? 'Exact URL matched in stale URLhaus cache.'
            : 'Exact URL matched in fresh URLhaus cache.',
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
              id: 'threat-intel-urlhaus-domain',
              moduleId: 'threat-intel',
              category: 'threat-intel',
              severity: isStale ? 'low' : 'medium',
              confidence: isStale ? 45 : 72,
              dedupeKey: 'threat-intel:domain-reputation',
              weight: isStale ? 0.45 : 0.72,
              scoreImpact: isStale ? 36 : 60,
              title: isStale
                ? 'URLhaus domain-level match (stale cache)'
                : 'Domain associated with URLhaus malware entries',
              explanation:
                'The registrable domain has malware URL entries in URLhaus (domain-level match, not an exact URL match).',
              evidence: {
                provider: this.name,
                matchType: 'domain',
                freshness,
                feedTimestamp: snapshot.fetchedAt ?? 0,
                matchedDomain: match.indicator.registrableDomain,
              },
            },
          ],
          note: 'Domain-level match in URLhaus local cache.',
        };
      }
    }

    // Optional live host-only API fallback when enabled and cache missed/empty
    if (this.allowLiveHostLookup && (!snapshot.rateLimitedUntil || now >= snapshot.rateLimitedUntil)) {
      if (!this.permissionCheckFn || (await this.permissionCheckFn())) {
        const live = await this.lookupHostLive(request.hostname, authKey);
        if (!live.ok) {
          return {
            providerId: this.id,
            providerName: this.name,
            status: 'error',
            reputation: 'unavailable',
            matchType: 'none',
            freshness,
            feedTimestamp: snapshot.fetchedAt,
            lookupTimestamp: now,
            signals: [],
            note: live.error ?? 'URLhaus host lookup failed.',
          };
        }
        if (live.listed) {
          return {
            providerId: this.id,
            providerName: this.name,
            status: 'matched',
            reputation: 'malicious',
            matchType: 'domain',
            freshness: 'live_api',
            feedTimestamp: now,
            lookupTimestamp: now,
            signals: [
              {
                id: 'threat-intel-urlhaus-host-live',
                moduleId: 'threat-intel',
                category: 'threat-intel',
                severity: 'medium',
                confidence: 78,
                dedupeKey: 'threat-intel:domain-reputation',
                weight: 0.75,
                scoreImpact: 64,
                title: 'Host listed in abuse.ch URLhaus API',
                explanation:
                  'Domain-only query to URLhaus API reported active or historical malware URLs on this host.',
                evidence: {
                  provider: this.name,
                  matchType: 'domain',
                  freshness: 'live_api',
                  threat: live.threat ?? 'malware_host',
                },
              },
            ],
            note: 'Host matched via domain-only URLhaus API query.',
          };
        }
        return {
          providerId: this.id,
          providerName: this.name,
          status: 'no_match',
          reputation: 'not_listed',
          matchType: 'none',
          freshness: 'live_api',
          feedTimestamp: now,
          lookupTimestamp: now,
          signals: [],
          note: 'Host not listed in URLhaus API.',
        };
      }
    }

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
            ? 'URLhaus local cache is empty; refresh feed to enable local matching.'
            : 'URLhaus local cache is expired; refresh required for verification.',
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
        ? 'Not matched in stale URLhaus cache; refresh recommended.'
        : 'Not listed in locally cached URLhaus feed.',
    };
  }
}

class UrlhausRateLimitError extends Error {
  constructor(
    message: string,
    readonly retryAfterMs: number,
  ) {
    super(message);
  }
}

class UrlhausNonRetryableError extends Error {}

async function readUrlhausTextWithLimit(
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
            throw new UrlhausNonRetryableError(
              'URLhaus response exceeded maximum payload limit.',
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
    throw new UrlhausNonRetryableError(
      'URLhaus response exceeded maximum payload limit.',
    );
  }
  return text;
}
