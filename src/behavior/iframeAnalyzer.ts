import { parseDomainStructure } from '@/analysis/domain/publicSuffix';
import type { DetectionSignal, IframeSecuritySnapshot } from '@/shared/types';
import { parseUrlSafely } from '@/shared/urlUtils';

export interface IframeAnalysisOutput {
  snapshot: IframeSecuritySnapshot;
  signals: DetectionSignal[];
}

const SUSPICIOUS_IFRAME_SCHEME_REGEX = /^(?:javascript|data|vbscript):/i;

export function isIframeStructurallyHidden(iframe: HTMLIFrameElement): boolean {
  if (iframe.hidden) {
    return true;
  }

  const widthAttr = iframe.getAttribute('width')?.trim();
  const heightAttr = iframe.getAttribute('height')?.trim();
  if (
    widthAttr === '0' ||
    heightAttr === '0' ||
    (widthAttr === '1' && heightAttr === '1')
  ) {
    return true;
  }

  const styleAttr = (iframe.getAttribute('style') ?? '').toLowerCase().replace(/\s+/g, '');
  if (
    styleAttr.includes('display:none') ||
    styleAttr.includes('visibility:hidden') ||
    styleAttr.includes('opacity:0') ||
    styleAttr.includes('width:0') ||
    styleAttr.includes('height:0') ||
    styleAttr.includes('left:-999') ||
    styleAttr.includes('top:-999')
  ) {
    return true;
  }

  return false;
}

/**
 * Classifies <iframe> visibility and origin relationships.
 * Intentionally does NOT treat visible third-party embeds as malicious.
 */
export function analyzeIframeSecurity(
  doc: Document,
  rawPageUrl: string,
  dynamicallyInsertedIframeCount = 0,
  dynamicHiddenIframeDetected = false,
): IframeAnalysisOutput {
  const parsedPage = parseUrlSafely(rawPageUrl);
  const pageOrigin = parsedPage?.origin ?? '';
  const pageDomain = parseDomainStructure(parsedPage?.hostname ?? '');

  const iframes = Array.from(doc.querySelectorAll('iframe'));
  let sameDomainIframeCount = 0;
  let thirdPartyIframeCount = 0;
  let hiddenIframeCount = 0;
  let hiddenThirdPartyIframeCount = 0;
  let suspiciousSchemeIframeCount = 0;
  let firstHiddenThirdPartyOrigin = '';

  for (const iframe of iframes) {
    const isHidden = isIframeStructurallyHidden(iframe);
    if (isHidden) {
      hiddenIframeCount += 1;
    }

    const rawSrc = iframe.getAttribute('src')?.trim() ?? '';
    if (!rawSrc || rawSrc === 'about:blank' || rawSrc.startsWith('#')) {
      sameDomainIframeCount += 1;
      continue;
    }

    if (SUSPICIOUS_IFRAME_SCHEME_REGEX.test(rawSrc)) {
      suspiciousSchemeIframeCount += 1;
      continue;
    }

    let resolvedSrc: URL;
    try {
      resolvedSrc = new URL(rawSrc, parsedPage?.href ?? rawPageUrl);
    } catch {
      continue;
    }

    if (resolvedSrc.protocol !== 'http:' && resolvedSrc.protocol !== 'https:') {
      continue;
    }

    const srcDomain = parseDomainStructure(resolvedSrc.hostname);
    const isSameOrganization = Boolean(
      (pageOrigin && resolvedSrc.origin === pageOrigin) ||
        (pageDomain.registrableDomain &&
          srcDomain.registrableDomain &&
          srcDomain.registrableDomain === pageDomain.registrableDomain),
    );

    if (isSameOrganization) {
      sameDomainIframeCount += 1;
    } else {
      thirdPartyIframeCount += 1;
      if (isHidden) {
        hiddenThirdPartyIframeCount += 1;
        if (!firstHiddenThirdPartyOrigin) {
          firstHiddenThirdPartyOrigin = resolvedSrc.origin;
        }
      }
    }
  }

  const signals: DetectionSignal[] = [];

  if (hiddenThirdPartyIframeCount > 0) {
    signals.push({
      id: 'behavior-hidden-external-iframe',
      moduleId: 'page-signals',
      category: 'dom-structure',
      severity: 'low',
      confidence: 55,
      dedupeKey: 'behavior-hidden-iframe',
      weight: 0.3,
      scoreImpact: 20,
      title: 'Hidden third-party iframe detected',
      explanation: `Found ${hiddenThirdPartyIframeCount} hidden iframe(s) pointing to external origin "${firstHiddenThirdPartyOrigin}" (common for analytics/SSO widgets unless paired with credential anomalies).`,
      evidence: {
        hiddenThirdPartyIframeCount,
        externalOrigin: firstHiddenThirdPartyOrigin,
      },
    });
  }

  if (suspiciousSchemeIframeCount > 0) {
    signals.push({
      id: 'behavior-suspicious-iframe-scheme',
      moduleId: 'page-signals',
      category: 'dom-structure',
      severity: 'medium',
      confidence: 74,
      dedupeKey: 'behavior-iframe-scheme',
      weight: 0.6,
      scoreImpact: 46,
      title: 'Iframe with javascript: or data: source',
      explanation:
        'An iframe uses a javascript: or data: URI instead of a standard web origin.',
      evidence: { suspiciousSchemeIframeCount },
    });
  }

  if (dynamicHiddenIframeDetected && hiddenThirdPartyIframeCount === 0) {
    signals.push({
      id: 'behavior-dynamic-hidden-iframe',
      moduleId: 'page-signals',
      category: 'dom-structure',
      severity: 'low',
      confidence: 60,
      dedupeKey: 'behavior-dynamic-iframe',
      weight: 0.4,
      scoreImpact: 30,
      title: 'Dynamically inserted hidden iframe detected',
      explanation:
        'A hidden iframe element was inserted dynamically after page load.',
      evidence: { dynamicallyInsertedIframeCount },
    });
  }

  return {
    snapshot: {
      totalIframes: iframes.length,
      sameDomainIframeCount,
      thirdPartyIframeCount,
      hiddenIframeCount,
      hiddenThirdPartyIframeCount,
      suspiciousSchemeIframeCount,
      dynamicallyInsertedIframeCount,
    },
    signals,
  };
}
