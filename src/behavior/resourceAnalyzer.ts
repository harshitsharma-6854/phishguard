import { isLoopbackAddress, parseDomainStructure } from '@/analysis/domain/publicSuffix';
import type { DetectionSignal, ExternalResourceSnapshot } from '@/shared/types';
import { parseUrlSafely } from '@/shared/urlUtils';

export interface ResourceAnalysisOutput {
  snapshot: ExternalResourceSnapshot;
  signals: DetectionSignal[];
}

const MAX_RECORDED_ORIGINS = 20;

/**
 * Inspects structural external resource origins for scripts, stylesheets, and iframes.
 * Never executes, fetches, or evaluates external scripts, and strips query parameters
 * by recording only resource origins.
 */
export function analyzeExternalResources(
  doc: Document,
  rawPageUrl: string,
): ResourceAnalysisOutput {
  const parsedPage = parseUrlSafely(rawPageUrl);
  const pageOrigin = parsedPage?.origin ?? '';
  const pageIsHttps = parsedPage?.protocol === 'https:';
  const pageDomain = parseDomainStructure(parsedPage?.hostname ?? '');

  const uniqueOrigins = new Set<string>();
  let externalScriptCount = 0;
  let externalStylesheetCount = 0;
  let externalIframeResourceCount = 0;
  let mixedContentResourceCount = 0;

  const inspectResourceUrl = (
    rawUrl: string | null,
    kind: 'script' | 'stylesheet' | 'iframe',
  ): void => {
    const trimmed = rawUrl?.trim();
    if (!trimmed || trimmed.startsWith('data:') || trimmed.startsWith('blob:')) {
      return;
    }

    let resolved: URL;
    try {
      resolved = new URL(trimmed, parsedPage?.href ?? rawPageUrl);
    } catch {
      return;
    }

    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
      return;
    }

    const resDomain = parseDomainStructure(resolved.hostname);
    const isThirdParty = Boolean(
      pageOrigin &&
        resolved.origin !== pageOrigin &&
        (!pageDomain.registrableDomain ||
          resDomain.registrableDomain !== pageDomain.registrableDomain),
    );

    if (isThirdParty) {
      if (uniqueOrigins.size < MAX_RECORDED_ORIGINS) {
        uniqueOrigins.add(resolved.origin);
      }
      if (kind === 'script') {
        externalScriptCount += 1;
      } else if (kind === 'stylesheet') {
        externalStylesheetCount += 1;
      } else {
        externalIframeResourceCount += 1;
      }
    }

    if (
      pageIsHttps &&
      resolved.protocol === 'http:' &&
      !isLoopbackAddress(resolved.hostname) &&
      (kind === 'script' || kind === 'iframe')
    ) {
      mixedContentResourceCount += 1;
    }
  };

  for (const script of Array.from(doc.querySelectorAll('script[src]'))) {
    inspectResourceUrl(script.getAttribute('src'), 'script');
  }

  for (const link of Array.from(doc.querySelectorAll('link[rel][href]'))) {
    const rel = (link.getAttribute('rel') ?? '').toLowerCase();
    if (rel.split(/\s+/).includes('stylesheet')) {
      inspectResourceUrl(link.getAttribute('href'), 'stylesheet');
    }
  }

  for (const iframe of Array.from(doc.querySelectorAll('iframe[src]'))) {
    inspectResourceUrl(iframe.getAttribute('src'), 'iframe');
  }

  const signals: DetectionSignal[] = [];
  if (mixedContentResourceCount > 0) {
    signals.push({
      id: 'behavior-mixed-active-content',
      moduleId: 'page-signals',
      category: 'dom-structure',
      severity: 'medium',
      confidence: 78,
      dedupeKey: 'behavior-mixed-content',
      weight: 0.6,
      scoreImpact: 48,
      title: 'Insecure HTTP active resource loaded on HTTPS page',
      explanation: `Detected ${mixedContentResourceCount} active script or iframe resource(s) loaded over unencrypted http:// inside an HTTPS page.`,
      evidence: { mixedContentResourceCount },
    });
  }

  return {
    snapshot: {
      externalScriptCount,
      externalStylesheetCount,
      externalIframeResourceCount,
      mixedContentResourceCount,
      uniqueExternalOrigins: Array.from(uniqueOrigins).sort(),
    },
    signals,
  };
}
