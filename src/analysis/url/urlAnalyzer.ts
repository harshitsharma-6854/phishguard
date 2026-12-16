import type { DetectionModule, ModuleExecutionResult } from '@/analysis/common';
import {
  isObfuscatedIpLiteral,
  parseDomainStructure,
} from '@/analysis/domain/publicSuffix';
import type { DetectionSignal } from '@/shared/types';
import { getTransportProtocol, parseUrlSafely, sanitizeUrlForPrivacy } from '@/shared/urlUtils';
import type { UrlAnalysisInput, UrlStructuralMetadata } from './types';

const REDIRECT_PARAM_NAMES = new Set([
  'redirect',
  'redirect_uri',
  'redirect_url',
  'return',
  'returnto',
  'return_url',
  'next',
  'url',
  'target',
  'dest',
  'destination',
  'continue',
  'goto',
]);

const DOMAIN_LIKE_SEGMENT_REGEX = /^(?:[a-z0-9-]+\.)+(?:com|net|org|io|co|biz|info|ru|cn|uk|de|app|dev)$/i;
const CREDENTIAL_ACTION_KEYWORDS = ['login', 'signin', 'verify', 'verification', 'password', 'secure', 'account', 'update', 'wallet', 'banking'];
const PERCENT_ENCODED_PAIR_REGEX = /%[0-9a-f]{2}/gi;
const DOUBLE_ENCODED_REGEX = /%25[0-9a-f]{2}/gi;

/**
 * Computes Shannon entropy (bits per character) for lexical randomness analysis.
 */
export function calculateShannonEntropy(input: string): number {
  if (!input) {
    return 0;
  }
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

function extractRawAuthority(rawUrl: string): string {
  const schemeEnd = rawUrl.indexOf('://');
  if (schemeEnd === -1) {
    return '';
  }
  const afterScheme = rawUrl.slice(schemeEnd + 3);
  const pathStart = afterScheme.search(/[/?#]/);
  return pathStart === -1 ? afterScheme : afterScheme.slice(0, pathStart);
}

/**
 * Phase 3 URL Intelligence Engine.
 * Performs deterministic lexical, structural, entropy, encoding, IP, port,
 * punycode, and misleading URL structure detection without external requests.
 */
export class UrlAnalyzer implements DetectionModule<UrlAnalysisInput, UrlStructuralMetadata> {
  readonly id = 'url-analysis' as const;
  readonly displayName = 'URL Analyzer';
  readonly lifecycle = 'ready' as const;

  async analyze(
    input: UrlAnalysisInput,
  ): Promise<ModuleExecutionResult<UrlStructuralMetadata>> {
    const start = performance.now();
    const rawTrimmed = (input.rawUrl ?? '').trim();
    const parsed = parseUrlSafely(rawTrimmed);

    if (!parsed) {
      return {
        moduleId: this.id,
        displayName: this.displayName,
        lifecycle: this.lifecycle,
        durationMs: Math.max(0, Math.round(performance.now() - start)),
        summary: 'Malformed URL syntax; structural extraction skipped safely.',
        metadata: {
          valid: false,
          sanitizedUrl: rawTrimmed,
          protocol: 'other',
          hostname: '',
          registrableDomain: '',
          port: '',
          pathname: '',
          pathDepth: 0,
          queryParamCount: 0,
          hasPunycodeLabel: false,
          hasUnicodeHostname: false,
          urlLength: rawTrimmed.length,
          domainLength: 0,
          subdomainCount: 0,
          shannonEntropy: 0,
          isIpAddress: false,
        },
        signals: [],
      };
    }

    const sanitizedUrl = sanitizeUrlForPrivacy(parsed.toString(), input.stripQueryParams);
    const domain = parseDomainStructure(parsed.hostname);
    const hostname = domain.normalizedHostname;
    const rawAuthority = extractRawAuthority(rawTrimmed);
    const rawHostWithoutPort = rawAuthority.includes('@')
      ? rawAuthority.slice(rawAuthority.lastIndexOf('@') + 1).split(':')[0] ?? ''
      : rawAuthority.split(':')[0] ?? '';
    const rawObfuscatedIp = isObfuscatedIpLiteral(rawHostWithoutPort);

    const hasPunycodeLabel = hostname.split('.').some((label) => label.startsWith('xn--'));
    const hasUnicodeHostname = /[^\x00-\x7F]/.test(rawHostWithoutPort);
    const pathSegments = parsed.pathname.split('/').filter(Boolean);
    const queryParamCount = Array.from(parsed.searchParams.keys()).length;
    const urlLength = rawTrimmed.length;
    const domainLength = hostname.length;

    const entropySample = `${hostname}${parsed.pathname}${parsed.search}`;
    const shannonEntropy = calculateShannonEntropy(entropySample);
    const pathEntropy = calculateShannonEntropy(`${parsed.pathname}${parsed.search}`);

    const signals: DetectionSignal[] = [];

    // 1. Credential / '@' authority obfuscation (e.g. https://apple.com@evil.example)
    if (parsed.username !== '' || parsed.password !== '' || rawAuthority.includes('@')) {
      signals.push({
        id: 'url-embedded-credentials',
        moduleId: this.id,
        category: 'url',
        severity: 'high',
        confidence: 95,
        dedupeKey: 'url-userinfo-at-trick',
        weight: 1,
        scoreImpact: 85,
        title: 'Embedded userinfo (@) in URL authority',
        explanation:
          'The URL contains an "@" authority prefix, a classic deception technique used to make the destination hostname look like a trusted domain.',
        evidence: {
          hasUsername: parsed.username !== '',
          actualHostname: hostname,
        },
      });
    }

    // 2. IP-address-based URL (public/non-loopback or obfuscated hex/int IP)
    if ((domain.isIpLiteral && !domain.isLoopbackOrLocal) || rawObfuscatedIp) {
      const isObfuscated = domain.isObfuscatedIp || rawObfuscatedIp;
      signals.push({
        id: 'url-ip-address-host',
        moduleId: this.id,
        category: 'url',
        severity: isObfuscated ? 'high' : 'medium',
        confidence: isObfuscated ? 90 : 80,
        dedupeKey: 'ip-address-host',
        weight: 0.9,
        scoreImpact: isObfuscated ? 80 : 60,
        title: isObfuscated
          ? 'Obfuscated numeric/hex IP address URL'
          : 'Direct IP-address URL instead of domain name',
        explanation:
          'Legitimate consumer websites rarely serve login or payment pages from raw or obfuscated IP addresses.',
        evidence: {
          hostname,
          rawHost: rawHostWithoutPort,
          obfuscated: isObfuscated,
        },
      });
    }

    // 3. Suspicious non-standard port on non-loopback host
    if (parsed.port && !domain.isLoopbackOrLocal) {
      const defaultPort = parsed.protocol === 'https:' ? '443' : '80';
      if (parsed.port !== defaultPort) {
        signals.push({
          id: 'url-unusual-port',
          moduleId: this.id,
          category: 'url',
          severity: 'medium',
          confidence: 70,
          dedupeKey: 'url-unusual-port',
          weight: 0.6,
          scoreImpact: 45,
          title: `Non-standard network port (:${parsed.port})`,
          explanation: `The URL targets non-standard port ${parsed.port} rather than default ${defaultPort}, which is uncommon for mainstream HTTPS services.`,
          evidence: {
            port: parsed.port,
            protocol: parsed.protocol,
          },
        });
      }
    }

    // 4. Punycode / Internationalized Domain Name (IDN)
    if (hasPunycodeLabel || hasUnicodeHostname) {
      signals.push({
        id: 'url-punycode-idn',
        moduleId: this.id,
        category: 'url',
        severity: 'medium',
        confidence: 75,
        dedupeKey: 'idn-punycode',
        weight: 0.75,
        scoreImpact: 55,
        title: 'Internationalized / Punycode domain (xn--)',
        explanation:
          'This hostname uses IDN punycode encoding. While valid for international domains, punycode can also mask visually deceptive homoglyph characters.',
        evidence: {
          hostname,
          hasPunycodeLabel,
          hasUnicodeHostname,
        },
      });
    }

    // 5. Excessive URL length (tiered to prevent false positives on normal URLs)
    if (urlLength >= 200) {
      signals.push({
        id: 'url-excessive-length',
        moduleId: this.id,
        category: 'url',
        severity: 'medium',
        confidence: 70,
        dedupeKey: 'url-length',
        weight: 0.55,
        scoreImpact: 45,
        title: 'Unusually long URL',
        explanation: `URL length (${urlLength} characters) exceeds typical navigation lengths and may be hiding deceptive parameters or tracking payloads.`,
        evidence: { urlLength },
      });
    } else if (urlLength >= 120) {
      signals.push({
        id: 'url-elevated-length',
        moduleId: this.id,
        category: 'url',
        severity: 'low',
        confidence: 50,
        dedupeKey: 'url-length',
        weight: 0.3,
        scoreImpact: 22,
        title: 'Long URL structure',
        explanation: `URL length (${urlLength} characters) is longer than average; often benign on query-heavy pages, but warrants context check.`,
        evidence: { urlLength },
      });
    }

    // 6. Excessive domain length
    if (domainLength >= 55) {
      signals.push({
        id: 'url-long-domain',
        moduleId: this.id,
        category: 'url',
        severity: 'medium',
        confidence: 65,
        dedupeKey: 'domain-length',
        weight: 0.5,
        scoreImpact: 40,
        title: 'Unusually long hostname',
        explanation: `Hostname length (${domainLength} characters) is abnormally long and can push the real registrable domain out of view.`,
        evidence: { domainLength, hostname },
      });
    }

    // 7. Excessive subdomain depth
    if (domain.subdomainCount >= 3) {
      signals.push({
        id: 'url-excessive-subdomains',
        moduleId: this.id,
        category: 'url',
        severity: domain.subdomainCount >= 4 ? 'high' : 'medium',
        confidence: 80,
        dedupeKey: 'excessive-subdomains',
        weight: 0.75,
        scoreImpact: domain.subdomainCount >= 4 ? 70 : 50,
        title: `Deep subdomain nesting (${domain.subdomainCount} levels)`,
        explanation:
          'Multiple chained subdomains are frequently used in phishing URLs to prepend familiar words before an attacker-controlled registrable domain.',
        evidence: {
          subdomainCount: domain.subdomainCount,
          registrableDomain: domain.registrableDomain,
        },
      });
    }

    // 8. High Shannon entropy in URL path/query (excluding short strings)
    const pathAndQueryLen = parsed.pathname.length + parsed.search.length;
    if (pathAndQueryLen >= 36 && pathEntropy >= 4.45) {
      signals.push({
        id: 'url-high-entropy',
        moduleId: this.id,
        category: 'url',
        severity: 'low',
        confidence: 55,
        dedupeKey: 'url-high-entropy',
        weight: 0.4,
        scoreImpact: 30,
        title: 'High-entropy URL path or query',
        explanation: `URL path/query exhibits high Shannon entropy (${pathEntropy} bits/char), indicative of randomized tokens, obfuscated payloads, or generated phishing links.`,
        evidence: {
          pathEntropy,
          sampleLength: pathAndQueryLen,
        },
      });
    }

    // 9. URL encoding / double-encoding obfuscation
    const rawPathAndQuery = `${parsed.pathname}${parsed.search}`;
    const percentMatches = rawPathAndQuery.match(PERCENT_ENCODED_PAIR_REGEX) ?? [];
    const doubleEncodedMatches = rawPathAndQuery.match(DOUBLE_ENCODED_REGEX) ?? [];
    if (doubleEncodedMatches.length > 0 || percentMatches.length >= 8) {
      signals.push({
        id: 'url-encoding-obfuscation',
        moduleId: this.id,
        category: 'url',
        severity: doubleEncodedMatches.length > 0 ? 'medium' : 'low',
        confidence: doubleEncodedMatches.length > 0 ? 75 : 55,
        dedupeKey: 'url-obfuscation',
        weight: 0.55,
        scoreImpact: doubleEncodedMatches.length > 0 ? 50 : 28,
        title: 'Heavy URL percent-encoding or double-encoding',
        explanation:
          'Repeated percent-encoding or double-encoded sequences (%25XX) can obscure destination paths or bypass naive keyword filters.',
        evidence: {
          percentPairCount: percentMatches.length,
          doubleEncodedCount: doubleEncodedMatches.length,
        },
      });
    }

    // 10. Suspicious double-slash redirect in path (e.g. https://evil.com//paypal.com)
    if (parsed.pathname.includes('//')) {
      signals.push({
        id: 'url-double-slash-path',
        moduleId: this.id,
        category: 'url',
        severity: 'low',
        confidence: 60,
        dedupeKey: 'url-double-slash',
        weight: 0.4,
        scoreImpact: 28,
        title: 'Unexpected double slash in URL path',
        explanation:
          'A "//" sequence inside the path can indicate path confusion or open-redirect chaining.',
        evidence: { pathname: parsed.pathname },
      });
    }

    // 11. Embedded external redirect URL inside query parameters
    let suspiciousRedirectParam: string | null = null;
    for (const [key, value] of parsed.searchParams.entries()) {
      if (REDIRECT_PARAM_NAMES.has(key.toLowerCase()) && /^https?:\/\//i.test(value)) {
        const target = parseUrlSafely(value);
        if (target && target.hostname.toLowerCase() !== hostname) {
          suspiciousRedirectParam = key;
          break;
        }
      }
    }
    if (suspiciousRedirectParam) {
      signals.push({
        id: 'url-external-redirect-param',
        moduleId: this.id,
        category: 'url',
        severity: 'medium',
        confidence: 70,
        dedupeKey: 'url-redirect-param',
        weight: 0.55,
        scoreImpact: 42,
        title: `Cross-domain redirect parameter (${suspiciousRedirectParam})`,
        explanation: `Query parameter "${suspiciousRedirectParam}" embeds an external HTTP(S) URL targeting a different host, a pattern often abused in open-redirect phishing flows.`,
        evidence: { parameter: suspiciousRedirectParam },
      });
    }

    // 12. Misleading domain-like path segment (e.g., https://evil.example/paypal.com/signin)
    const deceptivePathSegment = pathSegments.find(
      (segment) =>
        DOMAIN_LIKE_SEGMENT_REGEX.test(segment) &&
        segment.toLowerCase() !== domain.registrableDomain &&
        segment.toLowerCase() !== hostname,
    );
    if (deceptivePathSegment) {
      const hasCredentialKeyword = pathSegments.some((seg) =>
        CREDENTIAL_ACTION_KEYWORDS.some((kw) => seg.toLowerCase().includes(kw)),
      );
      signals.push({
        id: 'url-deceptive-domain-in-path',
        moduleId: this.id,
        category: 'url',
        severity: hasCredentialKeyword ? 'high' : 'medium',
        confidence: hasCredentialKeyword ? 85 : 68,
        dedupeKey: 'url-domain-in-path',
        weight: 0.8,
        scoreImpact: hasCredentialKeyword ? 72 : 48,
        title: 'Third-party domain name embedded in URL path',
        explanation: `The URL path contains "${deceptivePathSegment}", which differs from the actual registrable domain (${domain.registrableDomain}) and can mislead users.`,
        evidence: {
          embeddedSegment: deceptivePathSegment,
          actualRegistrableDomain: domain.registrableDomain,
        },
      });
    }

    return {
      moduleId: this.id,
      displayName: this.displayName,
      lifecycle: this.lifecycle,
      durationMs: Math.max(0, Math.round(performance.now() - start)),
      summary:
        signals.length === 0
          ? `Analyzed ${parsed.protocol.replace(':', '').toUpperCase()} URL structure (length ${urlLength}, entropy ${shannonEntropy}); no lexical anomalies found.`
          : `Detected ${signals.length} URL structural/lexical indicator(s) (entropy ${shannonEntropy}, length ${urlLength}).`,
      metadata: {
        valid: true,
        sanitizedUrl,
        protocol: getTransportProtocol(parsed),
        hostname,
        registrableDomain: domain.registrableDomain,
        port: parsed.port,
        pathname: parsed.pathname,
        pathDepth: pathSegments.length,
        queryParamCount,
        hasPunycodeLabel,
        hasUnicodeHostname,
        urlLength,
        domainLength,
        subdomainCount: domain.subdomainCount,
        shannonEntropy,
        isIpAddress: domain.isIpLiteral,
      },
      signals,
    };
  }
}
