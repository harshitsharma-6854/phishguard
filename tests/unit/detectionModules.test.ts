import { describe, expect, it } from 'vitest';
import { BrandImpersonationAnalyzer } from '@/analysis/brand/brandAnalyzer';
import { DomainIntelligenceAnalyzer } from '@/analysis/domain/domainAnalyzer';
import { UrlAnalyzer } from '@/analysis/url/urlAnalyzer';
import { PhishGuardRepository } from '@/storage/repository';
import { MemoryStorageAdapter } from '@/storage/storageAdapter';
import { ExternalFeedPlaceholderAdapter } from '@/threat-intel/adapters/externalFeedPlaceholder';
import { LocalRuleThreatAdapter } from '@/threat-intel/adapters/localRuleAdapter';
import { ThreatIntelRegistry } from '@/threat-intel/registry';

describe('Independent detection modules', () => {
  it('UrlAnalyzer extracts structural metadata and detects punycode labels', async () => {
    const analyzer = new UrlAnalyzer();
    const result = await analyzer.analyze({
      rawUrl: 'https://xn--pple-43d.example.com/a/b?token=secret',
      stripQueryParams: true,
    });

    expect(result.lifecycle).toBe('ready');
    expect(result.signals.some((s) => s.id === 'url-punycode-idn')).toBe(true);
    expect(result.metadata.valid).toBe(true);
    expect(result.metadata.protocol).toBe('https');
    expect(result.metadata.pathDepth).toBe(2);
    expect(result.metadata.queryParamCount).toBe(1);
    expect(result.metadata.hasPunycodeLabel).toBe(true);
    expect(result.metadata.sanitizedUrl).toBe('https://xn--pple-43d.example.com/a/b');
  });

  it('DomainIntelligenceAnalyzer extracts domain labels, public suffix, and denies TLS cert inspection', async () => {
    const analyzer = new DomainIntelligenceAnalyzer();
    const domainResult = await analyzer.analyze({ hostname: 'auth.login.example.org' });
    expect(domainResult.lifecycle).toBe('ready');
    expect(domainResult.metadata.labelCount).toBe(4);
    expect(domainResult.metadata.subdomainCount).toBe(2);
    expect(domainResult.metadata.tld).toBe('org');
    expect(domainResult.metadata.registrableDomain).toBe('example.org');
    expect(domainResult.metadata.isIpLiteral).toBe(false);
    expect(domainResult.metadata.tlsCertificateInspectionSupported).toBe(false);
    expect(domainResult.signals).toEqual([]);

    const ipResult = await analyzer.analyze({ hostname: '192.0.2.1' });
    expect(ipResult.metadata.isIpLiteral).toBe(true);
    expect(ipResult.signals.some((s) => s.id === 'domain-ip-literal-host')).toBe(true);
  });

  it('BrandImpersonationAnalyzer evaluates benign domains cleanly with zero impersonation alerts', async () => {
    const analyzer = new BrandImpersonationAnalyzer();
    const result = await analyzer.analyze({
      hostname: 'example.com',
      origin: 'https://example.com',
    });
    expect(result.lifecycle).toBe('ready');
    expect(result.metadata.evaluated).toBe(true);
    expect(result.metadata.classification).toBe('none');
    expect(result.metadata.candidateBrand).toBeNull();
    expect(result.signals).toEqual([]);
  });

  it('ThreatIntelRegistry runs local rules and leaves external feeds unconfigured', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    await repo.addDomainRule('blocklist', 'blocked.example');

    const registry = new ThreatIntelRegistry();
    registry.register(new LocalRuleThreatAdapter(repo));
    registry.register(
      new ExternalFeedPlaceholderAdapter({
        id: 'external-stub',
        name: 'External Stub',
        requiresApiKey: false,
        privacyMode: 'Deferred',
        description: 'Deferred to Phase 5',
      }),
    );

    const lookup = await registry.lookupAll({
      sanitizedUrl: 'https://sub.blocked.example/login',
      hostname: 'sub.blocked.example',
    });

    expect(lookup.results).toHaveLength(2);
    expect(lookup.results[0]?.status).toBe('matched');
    expect(lookup.results[1]?.status).toBe('unconfigured');
    expect(lookup.signals).toHaveLength(1);
    expect(lookup.signals[0]?.id).toBe('local-blocklist-match');
  });
});
