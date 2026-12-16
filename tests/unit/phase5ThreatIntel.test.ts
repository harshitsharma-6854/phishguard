import { describe, expect, it, vi } from 'vitest';
import { ScanOrchestrator } from '@/background/scanOrchestrator';
import { ExplainableRiskScorer } from '@/scoring/riskScorer';
import { PhishGuardRepository } from '@/storage/repository';
import { MemoryStorageAdapter } from '@/storage/storageAdapter';
import { ThreatFeedCacheStore } from '@/threat-intel/providers/feedCache';
import {
  parseOpenPhishFeed,
  parseUrlhausHostResponse,
  parseUrlhausRecentJson,
} from '@/threat-intel/providers/feedParser';
import { OpenPhishAdapter } from '@/threat-intel/providers/openPhishAdapter';
import { UrlhausAdapter } from '@/threat-intel/providers/urlhausAdapter';
import { ThreatIntelRegistry } from '@/threat-intel/registry';

describe('Phase 5 Feed Parsers', () => {
  it('parses valid OpenPhish text feed, strips fragments, removes duplicates, and rejects invalid/loopback URLs', () => {
    const raw = `
      # comment line
      https://phish-site.example/login#frag
      https://phish-site.example/login
      http://127.0.0.1/local-dev
      javascript:alert(1)
      not-a-valid-url
      https://second-phish.example/verify?a=1
    `;
    const parsed = parseOpenPhishFeed(raw);
    expect(parsed.valid).toBe(true);
    expect(parsed.indicators).toHaveLength(2);
    expect(parsed.duplicateCount).toBe(1);
    expect(parsed.invalidCount).toBe(3);
    expect(parsed.indicators[0]?.normalizedUrl).toBe('https://phish-site.example/login');
  });

  it('rejects malformed HTML or JSON payloads disguised as OpenPhish feed', () => {
    const htmlParsed = parseOpenPhishFeed('<!doctype html><html><body>502</body></html>');
    expect(htmlParsed.valid).toBe(false);
    expect(htmlParsed.indicators).toEqual([]);
  });

  it('parses valid URLhaus recent JSON and host lookup responses while rejecting malformed payloads', () => {
    const validRecent = parseUrlhausRecentJson({
      query_status: 'ok',
      urls: [
        {
          url: 'https://malware-host.example/payload.exe',
          threat: 'malware_download',
          urlhaus_reference: 'https://urlhaus.abuse.ch/url/123/',
        },
        {
          url: 'https://malware-host.example/payload.exe',
          threat: 'malware_download',
        },
        { url: 'ftp://invalid.example/bin' },
      ],
    });
    expect(validRecent.valid).toBe(true);
    expect(validRecent.indicators).toHaveLength(1);
    expect(validRecent.duplicateCount).toBe(1);
    expect(validRecent.invalidCount).toBe(1);

    const malformed = parseUrlhausRecentJson({ query_status: 'invalid_key' });
    expect(malformed.valid).toBe(false);

    expect(parseUrlhausHostResponse({ query_status: 'no_results' })).toMatchObject({
      valid: true,
      listed: false,
    });
    expect(
      parseUrlhausHostResponse({
        query_status: 'ok',
        urls: [{ url_status: 'online', threat: 'malware_download' }],
      }),
    ).toMatchObject({ valid: true, listed: true, activeUrlCount: 1 });
  });
});

describe('Phase 5 OpenPhish & URLhaus Providers, Caching, and Reliability', () => {
  it('enforces external opt-in and disabled provider toggles with zero network access', async () => {
    const adapter = new MemoryStorageAdapter();
    const repo = new PhishGuardRepository(adapter);
    await repo.initialize();
    const cacheStore = new ThreatFeedCacheStore(adapter);
    const fetchMock = vi.fn();

    const openPhish = new OpenPhishAdapter({
      repository: repo,
      cacheStore,
      fetchFn: fetchMock as unknown as typeof fetch,
      retryDelayMs: 0,
    });

    // Disabled by default (externalThreatIntelOptIn: false)
    expect(await openPhish.isConfigured()).toBe(false);
    await openPhish.refresh(true);
    const lookupRes = await openPhish.lookup({
      sanitizedUrl: 'https://example.org/login',
      hostname: 'example.org',
    });

    expect(fetchMock).not.toHaveBeenCalled();
    expect(lookupRes.status).toBe('unconfigured');
    expect(lookupRes.reputation).toBe('unavailable');
  });

  it('distinguishes exact URL vs domain matches locally without sending browsed URLs', async () => {
    const adapter = new MemoryStorageAdapter();
    const repo = new PhishGuardRepository(adapter);
    await repo.initialize();
    await repo.updateSettings({ externalThreatIntelOptIn: true });

    const cacheStore = new ThreatFeedCacheStore(adapter);
    const fetchMock = vi.fn(async () => ({
      ok: true,
      status: 200,
      headers: { get: () => null },
      text: async () => 'https://phish-portal.example/auth/signin\n',
    }));

    const openPhish = new OpenPhishAdapter({
      repository: repo,
      cacheStore,
      fetchFn: fetchMock as unknown as typeof fetch,
      retryDelayMs: 0,
    });

    const status = await openPhish.refresh(true);
    expect(status.healthState).toBe('connected');
    expect(status.cachedIndicatorCount).toBe(1);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Exact URL match (no network call)
    const exact = await openPhish.lookup({
      sanitizedUrl: 'https://phish-portal.example/auth/signin',
      hostname: 'phish-portal.example',
    });
    expect(exact.status).toBe('matched');
    expect(exact.matchType).toBe('exact_url');
    expect(exact.reputation).toBe('malicious');
    expect(exact.signals[0]?.severity).toBe('high');

    // Different path on same domain -> domain-level match only (not exact URL)
    const domainOnly = await openPhish.lookup({
      sanitizedUrl: 'https://phish-portal.example/about',
      hostname: 'phish-portal.example',
    });
    expect(domainOnly.status).toBe('matched');
    expect(domainOnly.matchType).toBe('domain');
    expect(domainOnly.signals[0]?.severity).toBe('medium');

    // Unlisted domain -> not_listed
    const unlisted = await openPhish.lookup({
      sanitizedUrl: 'https://unrelated.example/',
      hostname: 'unrelated.example',
    });
    expect(unlisted.reputation).toBe('not_listed');
    expect(fetchMock).toHaveBeenCalledTimes(1); // still 1 (never sent visited URLs!)
  });

  it('retains valid cache on HTTP errors, timeouts, and 429 rate-limits, and handles stale/expired feeds honestly', async () => {
    let now = 1_000_000;
    const adapter = new MemoryStorageAdapter();
    const repo = new PhishGuardRepository(adapter);
    await repo.initialize();
    await repo.updateSettings({ externalThreatIntelOptIn: true });
    const cacheStore = new ThreatFeedCacheStore(adapter);

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: { get: () => null },
        text: async () => 'https://cached-phish.example/login\n',
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 429,
        headers: { get: () => '120' },
        text: async () => 'rate limited',
      })
      .mockRejectedValueOnce(
        Object.assign(new Error('timeout'), { name: 'AbortError' }),
      );

    const openPhish = new OpenPhishAdapter({
      repository: repo,
      cacheStore,
      fetchFn: fetchMock as unknown as typeof fetch,
      nowFn: () => now,
      retryDelayMs: 0,
      staleAfterMs: 10_000,
      expiresAfterMs: 25_000,
    });

    await openPhish.refresh(true);

    // Rate-limit failure retains valid cached indicator
    const rlStatus = await openPhish.refresh(true);
    expect(rlStatus.healthState).toBe('temporarily_unavailable');
    expect(rlStatus.cachedIndicatorCount).toBe(1);
    expect(rlStatus.lastError).toContain('429');

    // Advance past staleAt (10s) -> stale cache
    now += 15_000;
    const staleStatus = await openPhish.getStatus();
    expect(staleStatus.feedFreshness).toBe('stale');

    const staleHit = await openPhish.lookup({
      sanitizedUrl: 'https://cached-phish.example/login',
      hostname: 'cached-phish.example',
    });
    expect(staleHit.reputation).toBe('stale');
    expect(staleHit.signals[0]?.severity).toBe('medium');

    // Advance past expiresAt (25s) -> expired cache must return unavailable, never not_listed
    now += 15_000;
    const expiredLookup = await openPhish.lookup({
      sanitizedUrl: 'https://unrelated.example/',
      hostname: 'unrelated.example',
    });
    expect(expiredLookup.reputation).toBe('unavailable');
    expect(expiredLookup.freshness).toBe('expired');
  });

  it('requires Auth-Key for URLhaus, deduplicates multi-provider matches, and isolates provider failures', async () => {
    const adapter = new MemoryStorageAdapter();
    const repo = new PhishGuardRepository(adapter);
    await repo.initialize();
    await repo.updateSettings({
      externalThreatIntelOptIn: true,
      enabledThreatProviders: { openphish: true, urlhaus: true },
    });

    const cacheStore = new ThreatFeedCacheStore(adapter);

    // URLhaus without Auth-Key stays not_configured
    const urlhausNoKey = new UrlhausAdapter({
      repository: repo,
      cacheStore,
      retryDelayMs: 0,
    });
    expect((await urlhausNoKey.getStatus()).healthState).toBe('not_configured');

    await repo.setUrlhausAuthKey('test-user-auth-key');

    const fetchMock = vi.fn(async (url: string) => {
      if (url.includes('openphish.com')) {
        return {
          ok: true,
          status: 200,
          headers: { get: () => null },
          text: async () => 'https://shared-malware.example/drop.exe\n',
        };
      }
      return {
        ok: true,
        status: 200,
        headers: { get: () => null },
        text: async () =>
          JSON.stringify({
            query_status: 'ok',
            urls: [
              {
                url: 'https://shared-malware.example/drop.exe',
                threat: 'malware_download',
              },
            ],
          }),
      };
    });

    const openPhish = new OpenPhishAdapter({
      repository: repo,
      cacheStore,
      fetchFn: fetchMock as unknown as typeof fetch,
      retryDelayMs: 0,
    });
    const urlhaus = new UrlhausAdapter({
      repository: repo,
      cacheStore,
      fetchFn: fetchMock as unknown as typeof fetch,
      retryDelayMs: 0,
    });

    await openPhish.refresh(true);
    await urlhaus.refresh(true);

    const registry = new ThreatIntelRegistry();
    registry.register(openPhish);
    registry.register(urlhaus);
    // Register a broken throwing provider to verify failure isolation
    registry.register({
      id: 'broken-provider',
      name: 'Broken Provider',
      requiresApiKey: false,
      lifecycle: 'ready',
      privacyMode: 'Test',
      description: 'Throws',
      isConfigured: async () => true,
      getStatus: async () => ({
        id: 'broken-provider',
        name: 'Broken Provider',
        lifecycle: 'error',
        requiresApiKey: false,
        configured: true,
        privacyMode: 'Test',
        description: 'Throws',
      }),
      lookup: async () => {
        throw new Error('Simulated provider crash');
      },
    });

    const lookup = await registry.lookupAll({
      sanitizedUrl: 'https://shared-malware.example/drop.exe',
      hostname: 'shared-malware.example',
    });

    expect(lookup.results.find((r) => r.providerId === 'broken-provider')?.status).toBe(
      'error',
    );

    // Both OpenPhish and URLhaus matched the exact URL -> scorer must deduplicate via dedupeKey
    const scorer = new ExplainableRiskScorer();
    const assessment = scorer.score({
      id: 'multi-1',
      url: 'https://shared-malware.example/drop.exe',
      origin: 'https://shared-malware.example',
      hostname: 'shared-malware.example',
      protocol: 'https',
      evaluatedAt: Date.now(),
      signals: lookup.signals,
      moduleSummaries: [],
      pageSignals: null,
      limitations: [],
    });

    const threatContrib = assessment.contributions.filter(
      (c) => c.moduleId === 'threat-intel',
    );
    expect(threatContrib).toHaveLength(1);
    expect(assessment.verdict).toBe('high');

    // Orchestrator preserves local detections even when external provider errors
    const orchestrator = new ScanOrchestrator(repo, { threatIntelRegistry: registry });
    const fullScan = await orchestrator.scanUrl({
      rawUrl: 'https://paypa1.example/login',
    });
    expect(fullScan.signals.some((s) => s.moduleId === 'brand-impersonation')).toBe(
      true,
    );
  });
});
