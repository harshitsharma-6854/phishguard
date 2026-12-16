import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { BrandImpersonationAnalyzer } from '@/analysis/brand/brandAnalyzer';
import { CURATED_BRAND_CATALOG } from '@/analysis/brand/brandCatalog';
import {
  normalizeCustomBrandDomain,
  toCustomBrandCatalogEntries,
} from '@/analysis/brand/customBrands';
import { ScanOrchestrator } from '@/background/scanOrchestrator';
import {
  previewCustomBrandsImport,
  serializeCustomBrandsExport,
} from '@/portability/customBrandsPortability';
import { t } from '@/shared/i18n';
import { PhishGuardRepository } from '@/storage/repository';
import { MemoryStorageAdapter } from '@/storage/storageAdapter';
import {
  getAlarmNameForProvider,
  PROVIDER_REFRESH_CADENCE_MINUTES,
  ScheduledRefreshManager,
  type AlarmsApiAdapter,
  type ChromeAlarmLike,
} from '@/threat-intel/scheduledRefresh';
import { createThreatIntelRegistry } from '@/threat-intel/providers/providerRegistry';

function createMemoryAlarmsAdapter(nowFn: () => number = () => 1_700_000_000_000): {
  adapter: AlarmsApiAdapter;
  alarms: Map<string, ChromeAlarmLike>;
  createCalls: Array<{ name: string; delayInMinutes?: number; periodInMinutes?: number }>;
  clearCalls: string[];
} {
  const alarms = new Map<string, ChromeAlarmLike>();
  const createCalls: Array<{
    name: string;
    delayInMinutes?: number;
    periodInMinutes?: number;
  }> = [];
  const clearCalls: string[] = [];

  const adapter: AlarmsApiAdapter = {
    create: (name, info) => {
      createCalls.push({ name, ...info });
      alarms.set(name, {
        name,
        periodInMinutes: info.periodInMinutes,
        scheduledTime: nowFn() + (info.delayInMinutes ?? info.periodInMinutes ?? 1) * 60_000,
      });
    },
    clear: (name) => {
      clearCalls.push(name);
      return alarms.delete(name);
    },
    getAll: async () => Array.from(alarms.values()),
  };

  return { adapter, alarms, createCalls, clearCalls };
}

describe('Phase 6: Scheduled Threat Intelligence Refresh & Concurrency', () => {
  it('stays disabled by default and creates zero alarms when opt-in or scheduling is false', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();

    const fetchMock = vi.fn(async () => new Response('', { status: 200 }));
    const { registry } = createThreatIntelRegistry({
      repository: repo,
      storageAdapter: repo.getStorageAdapter(),
      fetchFn: fetchMock as unknown as typeof fetch,
    });
    const alarmsMock = createMemoryAlarmsAdapter();
    const manager = new ScheduledRefreshManager({
      repository: repo,
      registry,
      alarms: alarmsMock.adapter,
    });

    await manager.syncAlarms();
    expect(alarmsMock.alarms.size).toBe(0);

    // Even if externalThreatIntelOptIn is enabled, scheduledRefreshEnabled defaults to false
    await repo.updateSettings({ externalThreatIntelOptIn: true });
    await manager.syncAlarms();
    expect(alarmsMock.alarms.size).toBe(0);
    expect(fetchMock).not.toHaveBeenCalled();

    const statuses = await manager.getEnrichedStatuses();
    for (const s of statuses) {
      expect(s.nextScheduledRefresh).toBeNull();
    }
  });

  it('creates provider-specific alarms without duplicates across restarts and clears disabled ones', async () => {
    const now = 1_700_000_000_000;
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    await repo.updateSettings({
      externalThreatIntelOptIn: true,
      scheduledRefreshEnabled: true,
      enabledThreatProviders: { openphish: true, urlhaus: true },
    });
    await repo.setUrlhausAuthKey('test-key');

    const { registry } = createThreatIntelRegistry({
      repository: repo,
      storageAdapter: repo.getStorageAdapter(),
      nowFn: () => now,
    });
    const alarmsMock = createMemoryAlarmsAdapter(() => now);
    const manager = new ScheduledRefreshManager({
      repository: repo,
      registry,
      alarms: alarmsMock.adapter,
      nowFn: () => now,
    });

    await manager.syncAlarms();
    expect(alarmsMock.alarms.size).toBe(2);
    expect(
      alarmsMock.alarms.get(getAlarmNameForProvider('openphish-community'))?.periodInMinutes,
    ).toBe(PROVIDER_REFRESH_CADENCE_MINUTES['openphish-community']);
    expect(
      alarmsMock.alarms.get(getAlarmNameForProvider('urlhaus-abusech'))?.periodInMinutes,
    ).toBe(PROVIDER_REFRESH_CADENCE_MINUTES['urlhaus-abusech']);

    // Simulate service worker restart calling syncAlarms() again -> no duplicate creates
    const createsAfterFirstSync = alarmsMock.createCalls.length;
    await manager.syncAlarms();
    expect(alarmsMock.createCalls.length).toBe(createsAfterFirstSync);

    const enriched = await manager.getEnrichedStatuses();
    const openPhishStatus = enriched.find((s) => s.id === 'openphish-community');
    expect(openPhishStatus?.scheduledCadenceMinutes).toBe(720);
    expect(typeof openPhishStatus?.nextScheduledRefresh).toBe('number');

    // Individual provider opt-out clears only that provider's alarm
    await repo.updateSettings({
      enabledThreatProviders: { openphish: true, urlhaus: false },
    });
    await manager.syncAlarms();
    expect(alarmsMock.alarms.size).toBe(1);
    expect(alarmsMock.alarms.has(getAlarmNameForProvider('openphish-community'))).toBe(true);
    expect(alarmsMock.alarms.has(getAlarmNameForProvider('urlhaus-abusech'))).toBe(false);

    // Global externalThreatIntelOptIn off clears remaining alarms & refuses alarm execution
    await repo.updateSettings({ externalThreatIntelOptIn: false });
    await manager.syncAlarms();
    expect(alarmsMock.alarms.size).toBe(0);
    const ran = await manager.handleAlarm(getAlarmNameForProvider('openphish-community'));
    expect(ran).toBe(false);
  });

  it('prevents concurrent duplicate downloads and preserves cache on failed scheduled refresh', async () => {
    let now = 1_700_000_000_000;
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    await repo.updateSettings({
      externalThreatIntelOptIn: true,
      scheduledRefreshEnabled: true,
      enabledThreatProviders: { openphish: true, urlhaus: false },
    });

    let mode: 'ok' | 'fail' = 'ok';
    let networkCalls = 0;
    const fetchMock = vi.fn(async () => {
      networkCalls += 1;
      await new Promise((r) => setTimeout(r, 15));
      if (mode === 'fail') {
        return new Response('Server error', { status: 500 });
      }
      return new Response('https://phish-concurrent.example/auth\n', { status: 200 });
    });

    const { registry } = createThreatIntelRegistry({
      repository: repo,
      storageAdapter: repo.getStorageAdapter(),
      fetchFn: fetchMock as unknown as typeof fetch,
      nowFn: () => now,
    });
    const alarmsMock = createMemoryAlarmsAdapter(() => now);
    const manager = new ScheduledRefreshManager({
      repository: repo,
      registry,
      alarms: alarmsMock.adapter,
      nowFn: () => now,
    });

    // Fire two concurrent refreshes -> only 1 fetch call should execute
    await Promise.all([
      manager.handleAlarm(getAlarmNameForProvider('openphish-community')),
      manager.triggerRefresh('openphish-community', true),
    ]);
    expect(networkCalls).toBe(1);

    let statuses = await manager.getEnrichedStatuses();
    let openPhish = statuses.find((s) => s.id === 'openphish-community');
    expect(openPhish?.cachedIndicatorCount).toBe(1);

    // Next alarm fails -> cache must still contain 1 indicator and error recorded
    mode = 'fail';
    now += 12 * 60 * 60 * 1000;
    await manager.handleAlarm(getAlarmNameForProvider('openphish-community'));
    statuses = await manager.getEnrichedStatuses();
    openPhish = statuses.find((s) => s.id === 'openphish-community');
    expect(openPhish?.cachedIndicatorCount).toBe(1);
    expect(openPhish?.lastError).toBeTruthy();
  });
});

describe('Phase 6: Custom Protected Brands Validation, Detection & Portability', () => {
  it('validates IDNs, rejects invalid inputs/IPs/duplicates, and supports CRUD without modifying CURATED_BRAND_CATALOG', async () => {
    const initialCatalogSnapshot = JSON.stringify(CURATED_BRAND_CATALOG);
    expect(normalizeCustomBrandDomain('büro-bank.de')).toBe('xn--bro-bank-65a.de');
    expect(normalizeCustomBrandDomain('HTTPS://Portal.Acme.COM')).toBe('portal.acme.com');
    expect(normalizeCustomBrandDomain('192.168.1.50')).toBeNull();
    expect(normalizeCustomBrandDomain('javascript:alert(1)')).toBeNull();
    expect(normalizeCustomBrandDomain('localhost')).toBeNull();
    expect(normalizeCustomBrandDomain('acme.com/login')).toBeNull();

    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();

    const invalidIp = await repo.saveCustomBrand({
      brandName: 'Bad IP Brand',
      officialDomain: '10.0.0.1',
    });
    expect(invalidIp.error).toBeTruthy();

    const added = await repo.saveCustomBrand({
      brandName: 'Acme Corp',
      officialDomain: 'acmecorp.com',
      commonVariants: ['acme-sso.net'],
      aliases: ['acme', 'acmecorp'],
      description: 'Corporate SSO portal',
    });
    expect(added.error).toBeUndefined();
    expect(added.customBrands).toHaveLength(1);

    // Duplicate domain/brand rejected
    const duplicate = await repo.saveCustomBrand({
      brandName: 'Acme Duplicate',
      officialDomain: 'acmecorp.com',
    });
    expect(duplicate.error).toMatch(/already exists/i);

    // Edit, toggle, delete
    const brandId = added.customBrands[0]!.id;
    const edited = await repo.saveCustomBrand({
      id: brandId,
      brandName: 'Acme Corp Global',
      officialDomain: 'acmecorp.com',
      commonVariants: ['acme-sso.net', 'acmelogin.com'],
      aliases: ['acme', 'acmecorp'],
    });
    expect(edited.customBrands[0]?.commonVariants).toContain('acmelogin.com');

    const toggled = await repo.toggleCustomBrand(brandId, false);
    expect(toggled.customBrands[0]?.enabled).toBe(false);

    const removed = await repo.deleteCustomBrand(brandId);
    expect(removed).toHaveLength(0);

    expect(JSON.stringify(CURATED_BRAND_CATALOG)).toBe(initialCatalogSnapshot);
  });

  it('detects custom-brand impersonation (homoglyphs, combo-squatting, leetspeak) while recognizing variants & ignoring path mentions', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    await repo.saveCustomBrand({
      brandName: 'Acme Financial',
      officialDomain: 'acmefinancial.example',
      commonVariants: ['acmelogin.example'],
      aliases: ['acmefinancial', 'acme'],
    });

    const orchestrator = new ScanOrchestrator(repo);

    // Official custom domain -> not flagged
    const official = await orchestrator.scanUrl({
      rawUrl: 'https://portal.acmefinancial.example/dashboard',
    });
    expect(official.signals.some((s) => s.category === 'brand')).toBe(false);

    // Legitimate variant domain -> not flagged
    const variant = await orchestrator.scanUrl({
      rawUrl: 'https://acmelogin.example/sso',
    });
    expect(variant.signals.some((s) => s.category === 'brand')).toBe(false);

    // Unrelated domain mentioning alias only in path -> not flagged as impersonation
    const pathMention = await orchestrator.scanUrl({
      rawUrl: 'https://techblog.example/articles/acme/security-update',
    });
    expect(pathMention.signals.some((s) => s.category === 'brand')).toBe(false);

    // Combo-squatting lookalike targeting custom brand
    const combo = await orchestrator.scanUrl({
      rawUrl: 'https://acme-verify-account.example/signin',
    });
    expect(combo.signals.some((s) => s.category === 'brand')).toBe(true);
    expect(combo.score).toBeGreaterThanOrEqual(60);

    // Unicode homoglyph punycode impersonation targeting custom brand (Cyrillic а in acme)
    const brands = await repo.getCustomBrands();
    const analyzer = new BrandImpersonationAnalyzer();
    const homoglyphHost = new URL('https://\u0430cme.example').hostname;
    const homoglyphResult = await analyzer.analyze({
      hostname: homoglyphHost,
      origin: `https://${homoglyphHost}`,
      customBrands: toCustomBrandCatalogEntries(brands),
    });
    expect(
      homoglyphResult.signals.some((s) => s.id === 'brand-homoglyph-impersonation'),
    ).toBe(true);

    // Disabling the custom brand stops custom-brand detection cleanly
    await repo.toggleCustomBrand(brands[0]!.id, false);
    const afterDisable = await orchestrator.scanUrl({
      rawUrl: 'https://acme-verify-account.example/signin',
    });
    expect(afterDisable.signals.some((s) => s.category === 'brand')).toBe(false);
  });

  it('exports and validates custom brand JSON imports with merge/replace safety', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    await repo.saveCustomBrand({
      brandName: 'NorthStar Cloud',
      officialDomain: 'northstarcloud.example',
      aliases: ['northstar'],
    });

    const existing = await repo.getCustomBrands();
    const exportedJson = serializeCustomBrandsExport(existing);
    const parsedExport = JSON.parse(exportedJson);
    expect(parsedExport.schemaVersion).toBe(1);
    expect(parsedExport.exportType).toBe('custom-brands');

    const incomingPayload = JSON.stringify({
      schemaVersion: 1,
      exportedAt: new Date().toISOString(),
      exportType: 'custom-brands',
      brands: [
        {
          brandName: 'NorthStar Cloud',
          officialDomain: 'northstarcloud.example',
          commonVariants: ['ns-portal.example'],
          aliases: ['northstar'],
          enabled: true,
        },
        {
          brandName: 'Beta Bank',
          officialDomain: 'betabank.example',
          commonVariants: [],
          aliases: ['betabank'],
          enabled: true,
        },
        {
          brandName: 'Malicious Script',
          officialDomain: 'javascript:alert(1)',
        },
      ],
    });

    const preview = previewCustomBrandsImport(incomingPayload, existing, { mode: 'merge' });
    expect(preview.valid).toBe(true);
    expect(preview.validCount).toBe(2);
    expect(preview.invalidCount).toBe(1);
    expect(preview.existingMatchCount).toBe(1);

    const mergeResult = await repo.importCustomBrands(preview.parsedBrands, 'merge');
    expect(mergeResult.addedCount).toBe(1);
    expect(mergeResult.updatedCount).toBe(1);
    expect(mergeResult.customBrands).toHaveLength(2);

    const replaceResult = await repo.importCustomBrands(
      [preview.parsedBrands[1]!],
      'replace',
    );
    expect(replaceResult.customBrands).toHaveLength(1);
    expect(replaceResult.customBrands[0]?.officialDomain).toBe('betabank.example');
  });
});

describe('Phase 6: Localization (i18n) & Manifest Resource Integrity', () => {
  it('resolves bundled English i18n keys cleanly and falls back gracefully on unknown keys', () => {
    expect(t('extName')).toBe('PhishGuard – Website Security Scanner');
    expect(t('appTagline')).toBe('Browse Smart. Stay Protected.');
    expect(t('bannerDismiss')).toBe('Dismiss for this site');
    expect(t('missingCustomFallbackKey')).toBe('missingCustomFallbackKey');
  });

  it('ensures public/manifest.json declares default_locale and valid __MSG_ keys in public/_locales/en/messages.json', () => {
    const manifest = JSON.parse(
      readFileSync(resolve(process.cwd(), 'public/manifest.json'), 'utf8'),
    );
    const messages = JSON.parse(
      readFileSync(resolve(process.cwd(), 'public/_locales/en/messages.json'), 'utf8'),
    );

    expect(manifest.manifest_version).toBe(3);
    expect(manifest.default_locale).toBe('en');
    expect(manifest.permissions).toContain('alarms');
    expect(manifest.permissions).not.toContain('<all_urls>');
    expect(messages.extName?.message).toBeTruthy();
    expect(messages.extDescription?.message).toBeTruthy();
    expect(messages.actionTitle?.message).toBeTruthy();
  });
});
