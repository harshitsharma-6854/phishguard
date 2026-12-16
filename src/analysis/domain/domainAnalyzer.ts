import type { DetectionModule, ModuleExecutionResult } from '@/analysis/common';
import type { DetectionSignal } from '@/shared/types';
import { DohDomainProvider } from './dohProvider';
import { parseDomainStructure } from './publicSuffix';
import { RdapDomainProvider } from './rdapProvider';
import type {
  DomainAnalysisInput,
  DomainEnrichmentProvider,
  DomainIntelligenceMetadata,
  RdapEnrichmentStatus,
} from './types';

const HIGH_ABUSE_TLDS = new Set([
  'zip',
  'mov',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'top',
  'click',
  'work',
  'country',
  'kim',
  'men',
  'loan',
]);

/**
 * Phase 3 Domain Intelligence Engine.
 * Performs public-suffix-aware domain decomposition, structural anomaly checks,
 * and optional opt-in RDAP domain age enrichment.
 */
export class DomainIntelligenceAnalyzer
  implements DetectionModule<DomainAnalysisInput, DomainIntelligenceMetadata>
{
  readonly id = 'domain-intelligence' as const;
  readonly displayName = 'Domain Analyzer';
  readonly lifecycle = 'ready' as const;

  constructor(
    private readonly rdapProvider: DomainEnrichmentProvider = new RdapDomainProvider({
      enabled: false,
    }),
    private readonly dohProvider: DohDomainProvider = new DohDomainProvider({
      enabled: false,
    }),
  ) {}

  async analyze(
    input: DomainAnalysisInput,
  ): Promise<ModuleExecutionResult<DomainIntelligenceMetadata>> {
    const start = performance.now();
    const parsed = parseDomainStructure(input.hostname);
    const signals: DetectionSignal[] = [];

    if (parsed.isIpLiteral && !parsed.isLoopbackOrLocal) {
      signals.push({
        id: 'domain-ip-literal-host',
        moduleId: this.id,
        category: 'domain',
        severity: parsed.isObfuscatedIp ? 'high' : 'medium',
        confidence: parsed.isObfuscatedIp ? 90 : 80,
        dedupeKey: 'ip-address-host',
        weight: 0.85,
        scoreImpact: parsed.isObfuscatedIp ? 80 : 60,
        title: 'IP-literal host without domain registration',
        explanation:
          'The destination is an IP address rather than a registered domain name, bypassing standard domain identity expectations.',
        evidence: {
          hostname: parsed.normalizedHostname,
          obfuscated: parsed.isObfuscatedIp,
        },
      });
    }

    if (!parsed.isIpLiteral && parsed.subdomainCount >= 3) {
      signals.push({
        id: 'domain-excessive-subdomains',
        moduleId: this.id,
        category: 'domain',
        severity: parsed.subdomainCount >= 4 ? 'high' : 'medium',
        confidence: 80,
        dedupeKey: 'excessive-subdomains',
        weight: 0.75,
        scoreImpact: parsed.subdomainCount >= 4 ? 70 : 50,
        title: `Excessive subdomain hierarchy (${parsed.subdomainCount} levels)`,
        explanation: `Hostname nests ${parsed.subdomainCount} subdomain labels under registrable domain "${parsed.registrableDomain}".`,
        evidence: {
          subdomainCount: parsed.subdomainCount,
          registrableDomain: parsed.registrableDomain,
          publicSuffix: parsed.publicSuffix,
        },
      });
    }

    // Excessive hyphens inside the registrable domain label
    const registrableSld = parsed.registrableDomain.split('.')[0] ?? '';
    const hyphenCount = (registrableSld.match(/-/g) ?? []).length;
    if (!parsed.isIpLiteral && hyphenCount >= 4) {
      signals.push({
        id: 'domain-excessive-hyphens',
        moduleId: this.id,
        category: 'domain',
        severity: 'medium',
        confidence: 70,
        dedupeKey: 'domain-hyphenation',
        weight: 0.5,
        scoreImpact: 42,
        title: `Heavy hyphenation in registrable domain (${hyphenCount} hyphens)`,
        explanation: `Registrable label "${registrableSld}" contains ${hyphenCount} hyphens, a pattern often seen in generated phishing domains.`,
        evidence: {
          registrableDomain: parsed.registrableDomain,
          hyphenCount,
        },
      });
    }

    // Contextual low-weight TLD indicator (never sufficient alone for malicious verdict)
    if (!parsed.isIpLiteral && HIGH_ABUSE_TLDS.has(parsed.tld)) {
      signals.push({
        id: 'domain-elevated-abuse-tld',
        moduleId: this.id,
        category: 'domain',
        severity: 'low',
        confidence: 40,
        dedupeKey: 'domain-tld-context',
        weight: 0.25,
        scoreImpact: 18,
        title: `Elevated-abuse top-level domain (.${parsed.tld})`,
        explanation: `The .${parsed.tld} TLD experiences higher phishing concentration than traditional TLDs, though legitimate sites also use it.`,
        evidence: { tld: parsed.tld },
      });
    }

    // Optional opt-in RDAP lookup (strictly registrableDomain only, never full URL)
    let rdapStatus: RdapEnrichmentStatus = 'disabled';
    let registrationDate: string | null = null;
    let domainAgeDays: number | null = null;

    const shouldRunRdap =
      Boolean(input.rdapEnabled) &&
      !parsed.isIpLiteral &&
      !parsed.isLoopbackOrLocal &&
      Boolean(parsed.registrableDomain);

    if (shouldRunRdap) {
      const enrichment = await this.rdapProvider.lookupDomain(parsed.registrableDomain);
      rdapStatus = enrichment.status;
      registrationDate = enrichment.registrationDate;
      domainAgeDays = enrichment.domainAgeDays;

      if (enrichment.status === 'ok' && domainAgeDays !== null) {
        if (domainAgeDays < 30) {
          signals.push({
            id: 'domain-newly-registered',
            moduleId: this.id,
            category: 'domain',
            severity: 'medium',
            confidence: 75,
            dedupeKey: 'domain-age',
            weight: 0.65,
            scoreImpact: 48,
            title: `Recently registered domain (${domainAgeDays} day(s) old)`,
            explanation:
              'Verifiable RDAP records show this domain was registered within the past 30 days. Newly registered domains warrant extra scrutiny, though age alone is not proof of phishing.',
            evidence: {
              domainAgeDays,
              registrationDate: registrationDate ?? 'unknown',
            },
          });
        } else if (domainAgeDays < 90) {
          signals.push({
            id: 'domain-young-registration',
            moduleId: this.id,
            category: 'domain',
            severity: 'low',
            confidence: 55,
            dedupeKey: 'domain-age',
            weight: 0.35,
            scoreImpact: 24,
            title: `Young domain registration (${domainAgeDays} day(s) old)`,
            explanation:
              'Verifiable RDAP records show this domain is under 90 days old.',
            evidence: {
              domainAgeDays,
              registrationDate: registrationDate ?? 'unknown',
            },
          });
        }
      }
    }

    // Optional opt-in DNS-over-HTTPS enrichment (hostname-only)
    let dohStatus: RdapEnrichmentStatus = 'disabled';
    let dohResolvedIpCount = 0;
    let dohHasMx = false;

    const shouldRunDoh =
      Boolean(input.dohEnabled) &&
      !parsed.isIpLiteral &&
      !parsed.isLoopbackOrLocal &&
      Boolean(parsed.normalizedHostname);

    if (shouldRunDoh) {
      const dohResult = await this.dohProvider.lookupHostname(parsed.normalizedHostname);
      dohStatus = dohResult.status;
      dohResolvedIpCount = dohResult.resolvedIpCount;
      dohHasMx = dohResult.hasMx;
    }

    return {
      moduleId: this.id,
      displayName: this.displayName,
      lifecycle: this.lifecycle,
      durationMs: Math.max(0, Math.round(performance.now() - start)),
      summary: parsed.isIpLiteral
        ? `Identified IP literal host (${parsed.normalizedHostname}).`
        : `Parsed registrable domain "${parsed.registrableDomain}" (suffix .${parsed.publicSuffix || parsed.tld || 'none'}, ${parsed.subdomainCount} subdomain(s), RDAP: ${rdapStatus}).`,
      metadata: {
        hostname: parsed.normalizedHostname,
        labels: parsed.labels,
        labelCount: parsed.labelCount,
        subdomainCount: parsed.subdomainCount,
        tld: parsed.tld,
        publicSuffix: parsed.publicSuffix,
        registrableDomain: parsed.registrableDomain,
        isIpLiteral: parsed.isIpLiteral,
        isObfuscatedIp: parsed.isObfuscatedIp,
        isLoopbackOrLocal: parsed.isLoopbackOrLocal,
        tlsCertificateInspectionSupported: false,
        rdapStatus,
        registrationDate,
        domainAgeDays,
        dohStatus,
        dohResolvedIpCount,
        dohHasMx,
      },
      signals,
    };
  }
}
