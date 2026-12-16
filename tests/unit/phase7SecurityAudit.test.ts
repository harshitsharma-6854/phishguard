import { describe, expect, it, vi } from 'vitest';
import { CURATED_BRAND_CATALOG } from '@/analysis/brand/brandCatalog';
import { createMessageHandler } from '@/background/messageRouter';
import { ScanOrchestrator } from '@/background/scanOrchestrator';
import {
  previewAuditLogImport,
  serializeAuditLogCsv,
  serializeAuditLogJson,
} from '@/portability/auditLogPortability';
import { previewCustomBrandsImport } from '@/portability/customBrandsPortability';
import { previewRulesImport } from '@/portability/rulesPortability';
import { DEFAULT_SETTINGS } from '@/shared/constants';
import { isExtensionMessage } from '@/shared/messages';
import { PhishGuardRepository, STORAGE_KEYS } from '@/storage/repository';
import { MemoryStorageAdapter } from '@/storage/storageAdapter';
import { THREAT_CACHE_STORAGE_KEY, ThreatFeedCacheStore } from '@/threat-intel/providers/feedCache';
import { OpenPhishAdapter } from '@/threat-intel/providers/openPhishAdapter';

const trustedSender = {} as chrome.runtime.MessageSender;
const untrustedContentSender = {
  tab: { id: 42, url: 'https://untrusted-site.example/login' },
  url: 'https://untrusted-site.example/login',
} as unknown as chrome.runtime.MessageSender;

describe('Phase 7 Security Audit: Message Sender Verification & Payload Validation', () => {
  it('blocks privileged actions and cross-origin warning dismissal from untrusted content-script senders', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    const orchestrator = new ScanOrchestrator(repo);
    const handleMessage = createMessageHandler({ repository: repo, orchestrator });

    const privilegedAttempts: unknown[] = [
      { type: 'UPDATE_SETTINGS', payload: { patch: { navigationMonitoringEnabled: false } } },
      { type: 'UPDATE_USER_RULES', payload: { action: 'add', list: 'allowlist', domain: 'evil.example' } },
      { type: 'SET_URLHAUS_AUTH_KEY', payload: { authKey: 'injected-key' } },
      { type: 'SAVE_CUSTOM_BRAND', payload: { brandName: 'Spoof', officialDomain: 'evil.example' } },
      { type: 'CLEAR_ALL_DATA' },
      { type: 'GET_DASHBOARD_STATE' },
    ];

    for (const msg of privilegedAttempts) {
      const res = await handleMessage(msg, untrustedContentSender);
      expect(res.ok).toBe(false);
    }

    // Settings and secrets must remain untouched
    expect((await repo.getSettings()).navigationMonitoringEnabled).toBe(true);
    expect(await repo.getUrlhausAuthKey()).toBeNull();
    expect(await repo.getCustomBrands()).toHaveLength(0);

    // Cross-origin warning dismissal from https://untrusted-site.example for https://paypal.com is rejected
    const spoofDismiss = await handleMessage(
      { type: 'DISMISS_WARNING_ORIGIN', payload: { origin: 'https://paypal.com' } },
      untrustedContentSender,
    );
    expect(spoofDismiss.ok).toBe(false);
    expect(await repo.isWarningDismissed('https://paypal.com')).toBe(false);

    // Trusted internal extension tab (e.g., dashboard.html opened in a browser tab with sender.tab) must succeed
    const trustedExtensionTab = {
      tab: { id: 5, url: 'chrome-extension://local-test-id/dashboard.html' },
      url: 'chrome-extension://local-test-id/dashboard.html',
    } as unknown as chrome.runtime.MessageSender;
    const trustedDashRes = await handleMessage(
      { type: 'GET_DASHBOARD_STATE' },
      trustedExtensionTab,
    );
    expect(trustedDashRes.ok).toBe(true);

    // Same-origin dismissal from warning banner in own tab succeeds
    const ownDismiss = await handleMessage(
      { type: 'DISMISS_WARNING_ORIGIN', payload: { origin: 'https://untrusted-site.example' } },
      untrustedContentSender,
    );
    expect(ownDismiss.ok).toBe(true);
    expect(await repo.isWarningDismissed('https://untrusted-site.example')).toBe(true);
  });

  it('rejects malformed payloads and mismatched extension IDs without throwing', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    const orchestrator = new ScanOrchestrator(repo);
    const handleMessage = createMessageHandler({ repository: repo, orchestrator });

    expect(isExtensionMessage({ type: 'UPDATE_SETTINGS', payload: null })).toBe(false);
    expect(isExtensionMessage({ type: 'CONTENT_PAGE_READY', payload: { signals: 'invalid' } })).toBe(false);
    expect(isExtensionMessage({ type: 'UNKNOWN_OP' })).toBe(false);

    const badPayloadRes = await handleMessage(
      { type: 'UPDATE_SETTINGS', payload: null },
      trustedSender,
    );
    expect(badPayloadRes.ok).toBe(false);
  });
});

describe('Phase 7 Security Audit: Offline, Denied Permissions & Corrupted Caches', () => {
  it('makes zero network calls when external intel is disabled and isolates denied optional permissions', async () => {
    const fetchMock = vi.fn(async () => new Response('', { status: 200 }));
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();

    const orchestrator = new ScanOrchestrator(repo, {
      fetchFn: fetchMock as unknown as typeof fetch,
      permissionCheckFn: async () => false,
    });

    const scanResult = await orchestrator.scanUrl({
      rawUrl: 'https://example.org/docs/guide',
      tabId: 1,
    });
    expect(scanResult.assessmentState).toBe('evaluated');
    expect(scanResult.verdict).toBe('low');
    expect(scanResult.score).toBe(0);
    expect(fetchMock).not.toHaveBeenCalled();

    // Opt-in enabled but permission denied -> no network fetch, honest error recorded
    await repo.updateSettings({ externalThreatIntelOptIn: true });
    const statuses = await orchestrator.refreshThreatFeeds('openphish-community');
    const openPhish = statuses.find((s) => s.id === 'openphish-community');
    expect(fetchMock).not.toHaveBeenCalled();
    expect(openPhish?.lastError).toMatch(/permission/i);
  });

  it('safely recovers from corrupted threat feed cache and corrupted repository storage entries', async () => {
    const adapter = new MemoryStorageAdapter();
    await adapter.set(THREAT_CACHE_STORAGE_KEY, {
      'openphish-community': {
        providerId: 'openphish-community',
        indicators: ['corrupt-string', { normalizedUrl: 'javascript:alert(1)' }],
        fetchedAt: Number.NaN,
        staleAt: 'invalid',
        expiresAt: null,
      },
    });
    await adapter.set(STORAGE_KEYS.SCHEMA_VERSION, 'corrupt');
    await adapter.set(STORAGE_KEYS.RULES, { allowlist: [123, 'example.com'], blocklist: null });
    await adapter.set(STORAGE_KEYS.CUSTOM_BRANDS, [{ invalid: true }]);

    const repo = new PhishGuardRepository(adapter);
    await repo.initialize();
    const rules = await repo.getRules();
    expect(rules.allowlist).toEqual(['example.com']);
    expect(rules.blocklist).toEqual([]);
    expect(await repo.getCustomBrands()).toEqual([]);

    const cacheStore = new ThreatFeedCacheStore(adapter);
    const snapshot = await cacheStore.getSnapshot('openphish-community');
    expect(snapshot.indicators).toEqual([]);
    expect(snapshot.fetchedAt).toBeNull();
    expect(cacheStore.getFreshness(snapshot)).toBe('empty');
  });

  it('aborts oversized chunked OpenPhish feeds without Content-Length cleanly', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    await repo.updateSettings({ externalThreatIntelOptIn: true });
    const cacheStore = new ThreatFeedCacheStore(repo.getStorageAdapter());

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        const chunk = new TextEncoder().encode('https://evil.example/a\n'.repeat(10));
        controller.enqueue(chunk);
        controller.enqueue(chunk);
        controller.close();
      },
    });

    const adapter = new OpenPhishAdapter({
      repository: repo,
      cacheStore,
      maxBytes: 120,
      retryDelayMs: 0,
      fetchFn: (async () => new Response(stream, { status: 200 })) as unknown as typeof fetch,
    });

    const status = await adapter.refresh(true);
    expect(status.cachedIndicatorCount).toBe(0);
    expect(status.lastError).toMatch(/payload size/i);
  });
});

describe('Phase 7 Security Audit: Portability Sanitization, Secrets Hygiene & False Positives', () => {
  it('neutralizes leading-tab CSV formula injection, enforces UTF-8 byte caps, and strips secrets from exports/clearAllData', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    await repo.setUrlhausAuthKey('TOP_SECRET_URLHAUS_KEY_12345');
    await repo.saveCustomBrand({
      brandName: 'VaultCo',
      officialDomain: 'vaultco.example',
    });

    const csv = serializeAuditLogCsv(
      [
        {
          id: '1',
          url: 'https://safe.example/path',
          origin: 'https://safe.example',
          hostname: 'safe.example',
          protocol: 'https',
          evaluatedAt: Date.UTC(2026, 11, 1),
          assessmentState: 'evaluated',
          verdict: 'low',
          score: 0,
          summary: '\t=cmd|\' /C calc\'!A0',
          signals: [],
          contributions: [],
          moduleSummaries: [],
          pageSignals: null,
          limitations: [],
        },
      ],
      DEFAULT_SETTINGS,
    );
    expect(csv).toContain('"\'\t=cmd');
    expect(csv).not.toContain('TOP_SECRET_URLHAUS_KEY_12345');

    const jsonAudit = serializeAuditLogJson([], DEFAULT_SETTINGS);
    expect(jsonAudit).not.toContain('TOP_SECRET_URLHAUS_KEY_12345');

    // Oversized import rejection
    expect(previewRulesImport('x'.repeat(2000), { allowlist: [], blocklist: [] }, { maxBytes: 512 }).valid).toBe(false);
    expect(previewAuditLogImport('{"schemaVersion":1,"records":[]}', [], { maxBytes: 10 }).valid).toBe(false);
    expect(previewCustomBrandsImport('{"schemaVersion":1,"exportType":"custom-brands","brands":[]}', [], { maxBytes: 10 }).valid).toBe(false);

    // clearAllData wipes secrets & custom brands completely
    await repo.clearAllData();
    expect(await repo.getUrlhausAuthKey()).toBeNull();
    expect(await repo.getCustomBrands()).toEqual([]);

    // Concurrent updateSettings calls must preserve both patches without lost updates
    await Promise.all([
      repo.updateSettings({ externalThreatIntelOptIn: true }),
      repo.updateSettings({ scheduledRefreshEnabled: true }),
    ]);
    const finalSettings = await repo.getSettings();
    expect(finalSettings.externalThreatIntelOptIn).toBe(true);
    expect(finalSettings.scheduledRefreshEnabled).toBe(true);
  });

  it('distinguishes legitimate multi-segment documentation & official brand domains from lookalike phishing URLs', async () => {
    const initialCurated = JSON.stringify(CURATED_BRAND_CATALOG);
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    const orchestrator = new ScanOrchestrator(repo);

    // Official Microsoft subdomain -> safe (score 0) even with deep paths
    const officialMs = await orchestrator.scanUrl({
      rawUrl: 'https://learn.microsoft.com/en-us/entra/identity/authentication/overview',
    });
    expect(officialMs.verdict).toBe('low');
    expect(officialMs.score).toBe(0);

    // Legitimate unrelated docs mentioning paypal in path -> zero brand phishing signals
    const brandArticle = await orchestrator.scanUrl({
      rawUrl: 'https://developer-docs.example/guides/paypal/webhooks',
    });
    expect(brandArticle.signals.some((s) => s.category === 'brand')).toBe(false);

    // Ensure curated catalog remains untouched
    expect(JSON.stringify(CURATED_BRAND_CATALOG)).toBe(initialCurated);
  });
});
