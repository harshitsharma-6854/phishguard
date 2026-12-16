import { CURATED_BRAND_CATALOG } from '@/analysis/brand/brandCatalog';
import type { BrandCatalogEntry } from '@/analysis/brand/types';
import { parseDomainStructure } from '@/analysis/domain/publicSuffix';
import type { DetectionSignal, EvasionBehaviorSnapshot } from '@/shared/types';
import { parseUrlSafely } from '@/shared/urlUtils';

const LOGIN_TITLE_CUES = new Set([
  'login',
  'signin',
  'sign-in',
  'verify',
  'verification',
  'security',
  'account',
  'password',
  'authenticate',
  'authentication',
  'billing',
  'wallet',
  'suspended',
  'locked',
  'unlock',
  'webmail',
  'sso',
]);

function matchesOfficialBrand(hostname: string, brand: BrandCatalogEntry): boolean {
  const normalizedHost = hostname.toLowerCase();
  const validDomains = [...brand.officialDomains, ...brand.commonVariants];
  return validDomains.some(
    (domain) =>
      normalizedHost === domain.toLowerCase() ||
      normalizedHost.endsWith(`.${domain.toLowerCase()}`),
  );
}

export interface EvasionAnalysisOutput {
  snapshot: EvasionBehaviorSnapshot;
  signals: DetectionSignal[];
}

/**
 * Inspects strictly structural evasion patterns without reading form values,
 * passwords, cookies, clipboard contents, or body text:
 *  - Document <title> brand impersonation mismatch alongside auth cues/password inputs
 *  - Transparent clickjacking overlays
 *  - blob: / data: form submission targets
 *  - Inline clipboard hijack attributes on credential pages
 *  - Dynamically rewritten form action attributes
 */
export function analyzePageEvasion(
  doc: Document,
  rawPageUrl: string,
  options: {
    formActionRewritten?: boolean;
    customBrands?: BrandCatalogEntry[];
  } = {},
): EvasionAnalysisOutput {
  const parsedPage = parseUrlSafely(rawPageUrl);
  const hostname = parseDomainStructure(parsedPage?.hostname ?? '').normalizedHostname;
  const hasPasswordInput = doc.querySelector('input[type="password"]') !== null;

  // 1. Structural <title> vs. actual hostname brand impersonation check
  const rawTitle = (doc.title ?? '').toLowerCase();
  const titleTokens = rawTitle
    .replace(/[^a-z0-9-]+/g, ' ')
    .split(/\s+/)
    .filter(Boolean);
  const hasTitleAuthCue =
    hasPasswordInput || titleTokens.some((tok) => LOGIN_TITLE_CUES.has(tok));

  let titleBrandMismatchCandidate: string | null = null;
  if (hostname && hasTitleAuthCue && titleTokens.length > 0) {
    const catalog =
      options.customBrands && options.customBrands.length > 0
        ? [...CURATED_BRAND_CATALOG, ...options.customBrands]
        : CURATED_BRAND_CATALOG;

    for (const brand of catalog) {
      if (matchesOfficialBrand(hostname, brand)) {
        continue;
      }
      const brandMatched = brand.aliases.some((alias) =>
        alias.length >= 4 && titleTokens.includes(alias.toLowerCase()),
      );
      if (brandMatched) {
        titleBrandMismatchCandidate = brand.brandName;
        break;
      }
    }
  }

  // 2. Transparent full-screen overlay clickjacking heuristic (only on pages with forms)
  let transparentOverlayCount = 0;
  const hasForms = doc.querySelector('form') !== null;
  if (hasForms) {
    const candidates = Array.from(doc.querySelectorAll('div, section, a, iframe'));
    for (const el of candidates) {
      if (el.hasAttribute('data-phishguard-host')) {
        continue;
      }
      const style = (el.getAttribute('style') ?? '').toLowerCase().replace(/\s+/g, '');
      if (!style) {
        continue;
      }
      const isOverlayPositioned =
        style.includes('position:fixed') || style.includes('position:absolute');
      const isTransparent =
        style.includes('opacity:0;') ||
        style.endsWith('opacity:0') ||
        style.includes('opacity:0.0');
      const isLargeCover =
        style.includes('width:100%') ||
        style.includes('width:100vw') ||
        style.includes('inset:0');
      const allowsCapture = !style.includes('pointer-events:none');

      if (isOverlayPositioned && isTransparent && isLargeCover && allowsCapture) {
        transparentOverlayCount += 1;
      }
    }
  }

  // 3. blob: or data: form action targets
  let blobOrDataFormCount = 0;
  for (const form of Array.from(doc.querySelectorAll('form'))) {
    const action = (form.getAttribute('action') ?? '').trim().toLowerCase();
    if (action.startsWith('blob:') || action.startsWith('data:')) {
      blobOrDataFormCount += 1;
    }
  }

  // 4. Inline clipboard interception attributes alongside credential forms
  const clipboardHijackDetected =
    hasPasswordInput &&
    doc.querySelector('[oncopy], [oncut], [onpaste]') !== null;

  const formActionRewritten = Boolean(options.formActionRewritten);

  const signals: DetectionSignal[] = [];

  if (titleBrandMismatchCandidate) {
    signals.push({
      id: 'behavior-title-brand-mismatch',
      moduleId: 'page-signals',
      category: 'brand',
      severity: hasPasswordInput ? 'high' : 'medium',
      confidence: hasPasswordInput ? 86 : 68,
      dedupeKey: `title-brand-mismatch:${titleBrandMismatchCandidate.toLowerCase()}`,
      weight: hasPasswordInput ? 0.85 : 0.55,
      scoreImpact: hasPasswordInput ? 74 : 44,
      title: `Page title references ${titleBrandMismatchCandidate} login on unrelated host`,
      explanation: `The page title and authentication structure reference "${titleBrandMismatchCandidate}", while the actual host is "${hostname}".`,
      evidence: {
        brand: titleBrandMismatchCandidate,
        hostname,
        hasPasswordInput,
      },
    });
  }

  if (transparentOverlayCount > 0) {
    signals.push({
      id: 'behavior-clickjacking-overlay',
      moduleId: 'page-signals',
      category: 'dom-structure',
      severity: 'medium',
      confidence: 72,
      dedupeKey: 'behavior-clickjacking-overlay',
      weight: 0.6,
      scoreImpact: 46,
      title: 'Transparent clickjacking overlay detected over form page',
      explanation: `Detected ${transparentOverlayCount} transparent fixed/absolute full-coverage element(s) on a form page.`,
      evidence: { transparentOverlayCount },
    });
  }

  if (blobOrDataFormCount > 0) {
    signals.push({
      id: 'behavior-blob-data-form',
      moduleId: 'page-signals',
      category: 'dom-structure',
      severity: 'medium',
      confidence: 76,
      dedupeKey: 'behavior-blob-data-form',
      weight: 0.65,
      scoreImpact: 52,
      title: 'Form uses blob: or data: destination',
      explanation: 'A form specifies a blob: or data: target, an evasion pattern used to obscure submission destinations.',
      evidence: { blobOrDataFormCount },
    });
  }

  if (clipboardHijackDetected) {
    signals.push({
      id: 'behavior-clipboard-hijack',
      moduleId: 'page-signals',
      category: 'dom-structure',
      severity: 'medium',
      confidence: 65,
      dedupeKey: 'behavior-clipboard-hijack',
      weight: 0.45,
      scoreImpact: 36,
      title: 'Inline clipboard interception on credential page',
      explanation: 'A page with a password field defines inline clipboard handlers (oncopy/oncut/onpaste).',
      evidence: { hasPasswordInput: true },
    });
  }

  if (formActionRewritten) {
    signals.push({
      id: 'behavior-form-action-mutated',
      moduleId: 'page-signals',
      category: 'dom-structure',
      severity: 'medium',
      confidence: 74,
      dedupeKey: 'behavior-form-action-mutated',
      weight: 0.6,
      scoreImpact: 48,
      title: 'Form action attribute dynamically rewritten after page load',
      explanation: 'A script modified a <form> action attribute after initial DOM rendering.',
      evidence: { formActionRewritten: true },
    });
  }

  return {
    snapshot: {
      titleBrandMismatchCandidate,
      transparentOverlayCount,
      blobOrDataFormCount,
      clipboardHijackDetected,
      formActionRewritten,
    },
    signals,
  };
}
