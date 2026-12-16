import { describe, expect, it, vi } from 'vitest';
import { BrandImpersonationAnalyzer } from '@/analysis/brand/brandAnalyzer';
import { decodePunycodeHostname, normalizeHomoglyphs } from '@/analysis/brand/homoglyphs';
import { DomainIntelligenceAnalyzer } from '@/analysis/domain/domainAnalyzer';
import { parseDomainStructure } from '@/analysis/domain/publicSuffix';
import { RdapDomainProvider } from '@/analysis/domain/rdapProvider';
import { UrlAnalyzer, calculateShannonEntropy } from '@/analysis/url/urlAnalyzer';
import { ScanOrchestrator } from '@/background/scanOrchestrator';
import { ExplainableRiskScorer } from '@/scoring/riskScorer';
import type { DetectionSignal } from '@/shared/types';
import { PhishGuardRepository } from '@/storage/repository';
import { MemoryStorageAdapter } from '@/storage/storageAdapter';

describe('Phase 3 URL Intelligence Engine', () => {
  const analyzer = new UrlAnalyzer();

  it('leaves normal HTTPS websites free of suspicious signals', async () => {
    const res = await analyzer.analyze({
      rawUrl: 'https://docs.example.org/guides/getting-started',
      stripQueryParams: true,
    });
    expect(res.metadata.valid).toBe(true);
    expect(res.signals).toEqual([]);
  });

  it('detects overly long URLs with tiered severity', async () => {
    const longPath = 'a/'.repeat(110);
    const res = await analyzer.analyze({
      rawUrl: `https://example.org/${longPath}`,
      stripQueryParams: true,
    });
    expect(res.signals.some((s) => s.id === 'url-excessive-length')).toBe(true);
  });

  it('detects public IP-address and obfuscated hex IP URLs while ignoring loopback dev servers', async () => {
    const publicIp = await analyzer.analyze({
      rawUrl: 'http://198.51.100.24/signin',
      stripQueryParams: true,
    });
    expect(publicIp.signals.some((s) => s.id === 'url-ip-address-host')).toBe(true);

    const hexIp = await analyzer.analyze({
      rawUrl: 'http://0x7f000001/login',
      stripQueryParams: true,
    });
    expect(hexIp.signals.some((s) => s.id === 'url-ip-address-host')).toBe(true);

    const loopback = await analyzer.analyze({
      rawUrl: 'http://127.0.0.1:5173/',
      stripQueryParams: true,
    });
    expect(loopback.signals).toEqual([]);
  });

  it('detects suspicious deep subdomains, unusual ports, @-authority tricks, and redirect params', async () => {
    const res = await analyzer.analyze({
      rawUrl:
        'https://trusted.com@secure.login.verify.account.example.org:8443/auth//step?redirect=https://evil.example/steal',
      stripQueryParams: false,
    });
    const ids = res.signals.map((s) => s.id);
    expect(ids).toContain('url-embedded-credentials');
    expect(ids).toContain('url-unusual-port');
    expect(ids).toContain('url-excessive-subdomains');
    expect(ids).toContain('url-double-slash-path');
    expect(ids).toContain('url-external-redirect-param');
  });

  it('detects high-entropy obfuscated URL paths and double-encoding', async () => {
    const randomSegment = 'x9K2mP7qL4vR8zT1wB5nC3jF6hD0yG8sA2eU7iO4p';
    expect(calculateShannonEntropy(randomSegment)).toBeGreaterThan(4.4);

    const res = await analyzer.analyze({
      rawUrl: `https://example.org/${randomSegment}/%253Cscript%253E`,
      stripQueryParams: false,
    });
    const ids = res.signals.map((s) => s.id);
    expect(ids).toContain('url-high-entropy');
    expect(ids).toContain('url-encoding-obfuscation');
  });

  it('handles malformed URLs safely without throwing', async () => {
    const res = await analyzer.analyze({
      rawUrl: 'http://[::1:bad-url',
      stripQueryParams: true,
    });
    expect(res.metadata.valid).toBe(false);
    expect(res.signals).toEqual([]);
  });
});

describe('Phase 3 Domain Intelligence & Opt-in RDAP Adapter', () => {
  it('parses public-suffix-aware domains accurately', () => {
    const bbc = parseDomainStructure('www.news.bbc.co.uk');
    expect(bbc.publicSuffix).toBe('co.uk');
    expect(bbc.registrableDomain).toBe('bbc.co.uk');
    expect(bbc.subdomains).toEqual(['www', 'news']);
    expect(bbc.subdomainCount).toBe(2);
  });

  it('transmits only registrable domain to RDAP, caches responses, and detects newly registered domains', async () => {
    const now = Date.UTC(2026, 11, 13);
    const tenDaysAgo = new Date(now - 10 * 86_400_000).toISOString();
    const fetchMock = vi.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        events: [{ eventAction: 'registration', eventDate: tenDaysAgo }],
      }),
    })) as unknown as typeof fetch;

    const rdap = new RdapDomainProvider({
      enabled: true,
      fetchFn: fetchMock,
      nowFn: () => now,
    });
    const analyzer = new DomainIntelligenceAnalyzer(rdap);

    const first = await analyzer.analyze({
      hostname: 'login.fresh-domain.example',
      rdapEnabled: true,
    });
    const second = await analyzer.analyze({
      hostname: 'portal.fresh-domain.example',
      rdapEnabled: true,
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String((fetchMock as ReturnType<typeof vi.fn>).mock.calls[0]?.[0])).toBe(
      'https://rdap.org/domain/fresh-domain.example',
    );
    expect(first.metadata.rdapStatus).toBe('ok');
    expect(first.metadata.domainAgeDays).toBe(10);
    expect(first.signals.some((s) => s.id === 'domain-newly-registered')).toBe(true);
    expect(second.metadata.domainAgeDays).toBe(10);
  });

  it('rejects invalid or future registration dates and handles RDAP timeouts safely without malicious findings', async () => {
    const now = Date.UTC(2026, 11, 13);
    const futureDate = new Date(now + 30 * 86_400_000).toISOString();

    const invalidDateProvider = new RdapDomainProvider({
      enabled: true,
      nowFn: () => now,
      fetchFn: vi.fn(async () => ({
        ok: true,
        status: 200,
        json: async () => ({
          events: [{ eventAction: 'registration', eventDate: futureDate }],
        }),
      })) as unknown as typeof fetch,
    });

    const invalidResult = await new DomainIntelligenceAnalyzer(invalidDateProvider).analyze({
      hostname: 'example.org',
      rdapEnabled: true,
    });
    expect(invalidResult.metadata.rdapStatus).toBe('unavailable');
    expect(invalidResult.metadata.domainAgeDays).toBeNull();
    expect(invalidResult.signals).toEqual([]);

    const timeoutProvider = new RdapDomainProvider({
      enabled: true,
      fetchFn: vi.fn(async () => {
        const err = new Error('The operation was aborted due to timeout');
        err.name = 'AbortError';
        throw err;
      }) as unknown as typeof fetch,
    });

    const timeoutResult = await new DomainIntelligenceAnalyzer(timeoutProvider).analyze({
      hostname: 'example.org',
      rdapEnabled: true,
    });
    expect(timeoutResult.metadata.rdapStatus).toBe('timeout');
    expect(timeoutResult.signals).toEqual([]);
  });
});

describe('Phase 3 Brand Impersonation & Homoglyph Engine', () => {
  const brandAnalyzer = new BrandImpersonationAnalyzer();

  it('recognizes official brand domains without false positives', async () => {
    const res = await brandAnalyzer.analyze({
      hostname: 'accounts.google.com',
      origin: 'https://accounts.google.com',
      pathname: '/signin',
    });
    expect(res.metadata.classification).toBe('official_brand_domain');
    expect(res.metadata.candidateBrand).toBe('Google');
    expect(res.signals).toEqual([]);
  });

  it('distinguishes legitimate brand mentions in paths and avoids false positives on unrelated words', async () => {
    const blogMention = await brandAnalyzer.analyze({
      hostname: 'techjournal.example.org',
      origin: 'https://techjournal.example.org',
      pathname: '/articles/apple-macbook-review',
    });
    expect(blogMention.metadata.classification).toBe('unrelated_brand_mention');
    expect(blogMention.signals).toEqual([]);

    const compoundWord = await brandAnalyzer.analyze({
      hostname: 'pineapple-recipes.org',
      origin: 'https://pineapple-recipes.org',
    });
    expect(compoundWord.signals).toEqual([]);

    const fourLetterUnrelated = await brandAnalyzer.analyze({
      hostname: 'beta.com',
      origin: 'https://beta.com',
    });
    expect(fourLetterUnrelated.signals).toEqual([]);
  });

  it('detects character-substitution, combo-squatting, subdomain impersonation, and lookalikes', async () => {
    const leet = await brandAnalyzer.analyze({
      hostname: 'paypa1.com',
      origin: 'https://paypa1.com',
    });
    expect(leet.signals.some((s) => s.id === 'brand-character-substitution')).toBe(true);

    const combo = await brandAnalyzer.analyze({
      hostname: 'paypal-security-verify.example',
      origin: 'https://paypal-security-verify.example',
    });
    expect(combo.signals.some((s) => s.id === 'brand-combosquatting-lure')).toBe(true);

    const subdomain = await brandAnalyzer.analyze({
      hostname: 'microsoft.com.account-verify.example',
      origin: 'https://microsoft.com.account-verify.example',
    });
    expect(subdomain.signals.some((s) => s.id === 'brand-subdomain-impersonation')).toBe(true);

    const lookalike = await brandAnalyzer.analyze({
      hostname: 'microsft.com',
      origin: 'https://microsft.com',
    });
    expect(lookalike.signals.some((s) => s.id === 'brand-lookalike-domain')).toBe(true);
  });

  it('decodes punycode and detects Unicode Cyrillic/Greek homoglyph impersonation', async () => {
    // Cyrillic 'а' (U+0430) in "pаypal" -> punycode "xn--pypal-4ve"
    const decoded = decodePunycodeHostname('xn--pypal-4ve.com');
    expect(decoded).toBe('p\u0430ypal.com');
    expect(normalizeHomoglyphs(decoded).skeleton).toBe('paypal.com');

    const res = await brandAnalyzer.analyze({
      hostname: 'xn--pypal-4ve.com',
      origin: 'https://xn--pypal-4ve.com',
    });
    expect(res.metadata.homoglyphDetected).toBe(true);
    expect(res.metadata.punycodeDecodedHostname).toBe('p\u0430ypal.com');
    expect(res.signals.some((s) => s.id === 'brand-homoglyph-impersonation')).toBe(true);
  });
});

describe('Phase 3 Risk Scoring Deduplication & Orchestrator Safety', () => {
  it('deduplicates overlapping signals, separates confidence from score, and avoids claiming unknown sites are safe', () => {
    const scorer = new ExplainableRiskScorer();

    const unknownSite = scorer.score({
      id: 'unknown-1',
      url: 'https://unlisted-example.org/',
      origin: 'https://unlisted-example.org',
      hostname: 'unlisted-example.org',
      protocol: 'https',
      evaluatedAt: Date.now(),
      signals: [],
      moduleSummaries: [],
      pageSignals: null,
      limitations: [],
    });
    expect(unknownSite.verdict).toBe('not_evaluated');
    expect(unknownSite.score).toBeNull();
    expect(unknownSite.confidence).toBeNull();

    const duplicateSignals: DetectionSignal[] = [
      {
        id: 'url-ip-address-host',
        moduleId: 'url-analysis',
        category: 'url',
        severity: 'medium',
        confidence: 80,
        dedupeKey: 'ip-address-host',
        weight: 0.9,
        scoreImpact: 60,
        title: 'IP address URL',
        explanation: 'URL signal',
      },
      {
        id: 'domain-ip-literal-host',
        moduleId: 'domain-intelligence',
        category: 'domain',
        severity: 'medium',
        confidence: 80,
        dedupeKey: 'ip-address-host',
        weight: 0.85,
        scoreImpact: 60,
        title: 'IP literal host',
        explanation: 'Domain signal',
      },
    ];

    const deduped = scorer.score({
      id: 'ip-1',
      url: 'http://198.51.100.10/login',
      origin: 'http://198.51.100.10',
      hostname: '198.51.100.10',
      protocol: 'http',
      evaluatedAt: Date.now(),
      signals: duplicateSignals,
      moduleSummaries: [],
      pageSignals: null,
      limitations: [],
    });

    expect(deduped.contributions).toHaveLength(1);
    expect(deduped.score).toBe(54);
    expect(deduped.confidence).toBe(80);
  });

  it('prevents stale in-flight navigation scans from overwriting newer tab assessments', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    await repo.updateSettings({ rdapEnrichmentEnabled: true });

    let resolveSlowRdap!: (val: unknown) => void;
    const slowFetch = vi.fn(
      () =>
        new Promise((resolve) => {
          resolveSlowRdap = resolve;
        }),
    ) as unknown as typeof fetch;

    const rdap = new RdapDomainProvider({ enabled: true, fetchFn: slowFetch });
    const orchestrator = new ScanOrchestrator(repo, { rdapProvider: rdap });

    // Start slow scan on tab 99
    const staleScanPromise = orchestrator.scanUrl({
      rawUrl: 'https://slow-old-site.example/login',
      tabId: 99,
    });

    // Simulate fast navigation to a newer site on tab 99 before RDAP resolves
    await repo.updateSettings({ rdapEnrichmentEnabled: false });
    const freshAssessment = await orchestrator.scanUrl({
      rawUrl: 'https://paypa1.com/login',
      tabId: 99,
    });

    // Now resolve the old slow RDAP call
    resolveSlowRdap({
      ok: false,
      status: 404,
      json: async () => ({}),
    });
    const staleResult = await staleScanPromise;

    const cachedTab = await repo.getTabAssessment(99);
    expect(cachedTab?.id).toBe(freshAssessment.id);
    expect(staleResult.id).toBe(freshAssessment.id);
  });
});
