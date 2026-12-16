import type { DetectionModule, ModuleExecutionResult } from '@/analysis/common';
import { parseDomainStructure } from '@/analysis/domain/publicSuffix';
import type { DetectionSignal } from '@/shared/types';
import { CURATED_BRAND_CATALOG } from './brandCatalog';
import {
  damerauLevenshtein,
  decodePunycodeHostname,
  normalizeHomoglyphs,
  normalizeLeetspeakVariants,
  normalizedSimilarity,
} from './homoglyphs';
import type {
  BrandAnalysisInput,
  BrandCatalogEntry,
  BrandImpersonationMetadata,
} from './types';

const PHISHING_LURE_TOKENS = new Set([
  'login',
  'signin',
  'sign-in',
  'verify',
  'verification',
  'secure',
  'security',
  'account',
  'update',
  'support',
  'billing',
  'auth',
  'recover',
  'recovery',
  'wallet',
  'alert',
  'confirm',
]);

function matchesOfficialBrandDomain(
  hostname: string,
  entry: BrandCatalogEntry,
): boolean {
  const allOfficial = [...entry.officialDomains, ...entry.commonVariants];
  return allOfficial.some(
    (domain) => hostname === domain || hostname.endsWith(`.${domain}`),
  );
}

/**
 * Phase 3 Brand Impersonation Engine.
 * Distinguishes official brand domains, benign unrelated brand mentions,
 * lookalike typosquats/homoglyphs, and subdomain/combo-squatting impersonation.
 */
export class BrandImpersonationAnalyzer
  implements DetectionModule<BrandAnalysisInput, BrandImpersonationMetadata>
{
  readonly id = 'brand-impersonation' as const;
  readonly displayName = 'Brand Impersonation Analyzer';
  readonly lifecycle = 'ready' as const;

  constructor(
    private readonly catalog: BrandCatalogEntry[] = CURATED_BRAND_CATALOG,
  ) {}

  async analyze(
    input: BrandAnalysisInput,
  ): Promise<ModuleExecutionResult<BrandImpersonationMetadata>> {
    const start = performance.now();
    const domain = parseDomainStructure(input.hostname);
    const hostname = domain.normalizedHostname;
    const signals: DetectionSignal[] = [];

    if (!hostname || domain.isIpLiteral) {
      return {
        moduleId: this.id,
        displayName: this.displayName,
        lifecycle: this.lifecycle,
        durationMs: Math.max(0, Math.round(performance.now() - start)),
        summary: 'Hostname is empty or an IP literal; brand domain matching skipped.',
        metadata: {
          evaluated: true,
          classification: 'none',
          candidateBrand: null,
          matchedAlias: null,
          similarityScore: null,
          punycodeDecodedHostname: null,
          homoglyphDetected: false,
          note: 'No domain labels available for brand comparison.',
        },
        signals: [],
      };
    }

    // 1. Official brand domain check (prevents false positives on legitimate brands)
    const catalog =
      input.customBrands && input.customBrands.length > 0
        ? [...this.catalog, ...input.customBrands]
        : this.catalog;

    for (const entry of catalog) {
      if (matchesOfficialBrandDomain(hostname, entry)) {
        return {
          moduleId: this.id,
          displayName: this.displayName,
          lifecycle: this.lifecycle,
          durationMs: Math.max(0, Math.round(performance.now() - start)),
          summary: `Verified official ${entry.brandName} domain (${hostname}).`,
          metadata: {
            evaluated: true,
            classification: 'official_brand_domain',
            candidateBrand: entry.brandName,
            matchedAlias: entry.id,
            similarityScore: 1,
            punycodeDecodedHostname: null,
            homoglyphDetected: false,
            note: `Hostname belongs to recognized official domain set for ${entry.brandName}.`,
          },
          signals: [],
        };
      }
    }

    const decodedHostname = hostname.includes('xn--')
      ? decodePunycodeHostname(hostname)
      : hostname;
    const decodedDomain = parseDomainStructure(decodedHostname);
    const registrableSld = (
      decodedDomain.registrableDomain.split('.')[0] ?? ''
    ).toLowerCase();
    const homoglyphInfo = normalizeHomoglyphs(decodedHostname);
    const decodedRegistrableSldHomoglyph = normalizeHomoglyphs(registrableSld);

    let candidateBrand: string | null = null;
    let matchedAlias: string | null = null;
    let bestSimilarity: number | null = null;
    let classification: BrandImpersonationMetadata['classification'] = 'none';

    // 2. Unicode Homoglyph / Confusable IDN Brand Impersonation
    if (homoglyphInfo.hasConfusableChars || homoglyphInfo.hasMixedScripts) {
      for (const entry of catalog) {
        for (const alias of entry.aliases) {
          const skeletonSld = decodedRegistrableSldHomoglyph.skeleton;
          const dist = damerauLevenshtein(skeletonSld, alias);
          const skeletonContainsBrand = skeletonSld
            .split('-')
            .some((token) => token === alias);
          if (skeletonSld === alias || skeletonContainsBrand || (alias.length >= 5 && dist <= 1)) {
            candidateBrand = entry.brandName;
            matchedAlias = alias;
            bestSimilarity = normalizedSimilarity(skeletonSld, alias);
            classification = 'impersonating_brand';
            signals.push({
              id: 'brand-homoglyph-impersonation',
              moduleId: this.id,
              category: 'brand',
              severity: 'high',
              confidence: 92,
              dedupeKey: `brand-impersonation:${entry.id}`,
              weight: 1,
              scoreImpact: 86,
              title: `Unicode homoglyph impersonation of ${entry.brandName}`,
              explanation: `The domain "${decodedHostname}" uses confusable/mixed-script Unicode characters that normalize to "${homoglyphInfo.skeleton}", closely resembling ${entry.brandName}.`,
              evidence: {
                brand: entry.brandName,
                punycodeHostname: hostname,
                decodedHostname,
                skeleton: homoglyphInfo.skeleton,
              },
            });
            break;
          }
        }
        if (signals.length > 0) {
          break;
        }
      }
    }

    // 3. Subdomain Brand Impersonation (e.g., paypal.com.verify-account.example)
    if (domain.subdomains.length > 0) {
      const subdomainTokens = domain.subdomains
        .join('.')
        .split(/[.-]/)
        .map((t) => t.toLowerCase())
        .filter(Boolean);

      for (const entry of catalog) {
        const matched = entry.aliases.find((alias) => subdomainTokens.includes(alias));
        if (matched) {
          candidateBrand = entry.brandName;
          matchedAlias = matched;
          bestSimilarity = 1;
          classification = 'impersonating_brand';
          const hasLure = subdomainTokens.some((t) => PHISHING_LURE_TOKENS.has(t));
          signals.push({
            id: 'brand-subdomain-impersonation',
            moduleId: this.id,
            category: 'brand',
            severity: 'high',
            confidence: hasLure ? 90 : 82,
            dedupeKey: `brand-impersonation:${entry.id}`,
            weight: 0.95,
            scoreImpact: hasLure ? 82 : 70,
            title: `Brand name "${entry.brandName}" placed in subdomain of unrelated host`,
            explanation: `The subdomain references "${matched}", but the actual registrable domain is "${domain.registrableDomain}" rather than an official ${entry.brandName} domain.`,
            evidence: {
              brand: entry.brandName,
              subdomains: domain.subdomains.join('.'),
              registrableDomain: domain.registrableDomain,
            },
          });
          break;
        }
      }
    }

    // 4. Combo-squatting & Lookalike / Character-Substitution Typosquatting in Registrable SLD
    if (signals.length === 0 && registrableSld) {
      const sldTokens = registrableSld.split('-').filter(Boolean);
      const hasLureToken = sldTokens.some((t) => PHISHING_LURE_TOKENS.has(t));
      const leetVariants = normalizeLeetspeakVariants(registrableSld);

      for (const entry of catalog) {
        let detected = false;
        for (const alias of entry.aliases) {
          // 4a. Combo-squatting: e.g. paypal-security-verify.com
          if (sldTokens.includes(alias) && sldTokens.length > 1) {
            if (hasLureToken) {
              candidateBrand = entry.brandName;
              matchedAlias = alias;
              bestSimilarity = 0.9;
              classification = 'impersonating_brand';
              signals.push({
                id: 'brand-combosquatting-lure',
                moduleId: this.id,
                category: 'brand',
                severity: 'high',
                confidence: 85,
                dedupeKey: `brand-impersonation:${entry.id}`,
                weight: 0.9,
                scoreImpact: 76,
                title: `Combo-squatting domain targeting ${entry.brandName}`,
                explanation: `Domain "${domain.registrableDomain}" combines the brand "${alias}" with credential/support lure terminology.`,
                evidence: {
                  brand: entry.brandName,
                  registrableDomain: domain.registrableDomain,
                },
              });
              detected = true;
              break;
            }
          }

          // 4b. Leetspeak / character substitution (e.g. paypa1, g00gle, micros0ft)
          const leetMatched = leetVariants.some(
            (variant) =>
              variant !== registrableSld &&
              (variant === alias || variant.split('-').includes(alias)),
          );
          if (leetMatched) {
            candidateBrand = entry.brandName;
            matchedAlias = alias;
            bestSimilarity = normalizedSimilarity(registrableSld, alias);
            classification = 'impersonating_brand';
            signals.push({
              id: 'brand-character-substitution',
              moduleId: this.id,
              category: 'brand',
              severity: 'high',
              confidence: 88,
              dedupeKey: `brand-impersonation:${entry.id}`,
              weight: 0.95,
              scoreImpact: 80,
              title: `Character-substitution lookalike targeting ${entry.brandName}`,
              explanation: `Domain "${domain.registrableDomain}" uses digit/character substitution resembling "${alias}" (${entry.brandName}).`,
              evidence: {
                brand: entry.brandName,
                registrableDomain: domain.registrableDomain,
                normalizedVariant: leetVariants[0] ?? registrableSld,
              },
            });
            detected = true;
            break;
          }

          // 4c. Damerau-Levenshtein lookalike check with strict false-positive length guards
          const maxAllowedDist = alias.length >= 8 ? 2 : alias.length >= 5 ? 1 : 0;
          if (maxAllowedDist > 0) {
            const dist = damerauLevenshtein(registrableSld, alias);
            if (dist > 0 && dist <= maxAllowedDist) {
              const sim = normalizedSimilarity(registrableSld, alias);
              candidateBrand = entry.brandName;
              matchedAlias = alias;
              bestSimilarity = sim;
              classification = 'suspicious_lookalike';
              signals.push({
                id: 'brand-lookalike-domain',
                moduleId: this.id,
                category: 'brand',
                severity: 'medium',
                confidence: 72,
                dedupeKey: `brand-impersonation:${entry.id}`,
                weight: 0.75,
                scoreImpact: 56,
                title: `Lookalike domain resembling ${entry.brandName}`,
                explanation: `Registrable label "${registrableSld}" is within edit distance ${dist} of ${entry.brandName} ("${alias}"). Similarity alone is not proof of phishing, but warrants caution.`,
                evidence: {
                  brand: entry.brandName,
                  editDistance: dist,
                  similarityScore: sim,
                  registrableDomain: domain.registrableDomain,
                },
              });
              detected = true;
              break;
            }
          }
        }
        if (detected) {
          break;
        }
      }
    }

    // 5. Distinguish benign brand mention in URL path (do NOT flag as phishing)
    if (signals.length === 0 && input.pathname) {
      const lowerPath = input.pathname.toLowerCase();
      for (const entry of catalog) {
        const pathMatched = entry.aliases.find((alias) => {
          const escaped = alias.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          return new RegExp(`(^|[/\\-_])${escaped}([/\\-_]|$)`).test(lowerPath);
        });
        if (pathMatched) {
          candidateBrand = entry.brandName;
          matchedAlias = pathMatched;
          classification = 'unrelated_brand_mention';
          break;
        }
      }
    }

    const summary =
      classification === 'impersonating_brand' || classification === 'suspicious_lookalike'
        ? `Flagged potential ${candidateBrand} impersonation/lookalike (${classification.replace('_', ' ')}).`
        : classification === 'unrelated_brand_mention'
          ? `Brand keyword "${matchedAlias}" appears in path on unrelated domain; not flagged as impersonation.`
          : 'No brand impersonation or lookalike patterns detected.';

    return {
      moduleId: this.id,
      displayName: this.displayName,
      lifecycle: this.lifecycle,
      durationMs: Math.max(0, Math.round(performance.now() - start)),
      summary,
      metadata: {
        evaluated: true,
        classification,
        candidateBrand,
        matchedAlias,
        similarityScore: bestSimilarity,
        punycodeDecodedHostname: decodedHostname !== hostname ? decodedHostname : null,
        homoglyphDetected: homoglyphInfo.hasConfusableChars || homoglyphInfo.hasMixedScripts,
        note:
          classification === 'unrelated_brand_mention'
            ? 'Legitimate brand mentions in content paths are distinguished from domain impersonation.'
            : 'Brand catalog, homoglyph, and edit-distance checks completed.',
      },
      signals,
    };
  }
}
