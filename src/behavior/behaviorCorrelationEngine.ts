import type {
  BehaviorCorrelationSnapshot,
  BehaviorTelemetry,
  DetectionSignal,
  PageSignals,
} from '@/shared/types';

export interface BehaviorCorrelationInput {
  pageSignals: PageSignals | null;
  behaviorTelemetry?: BehaviorTelemetry | null;
  existingSignals: DetectionSignal[];
  pageProtocol?: 'https' | 'http' | 'other';
  isLoopbackHost?: boolean;
}

export interface BehaviorCorrelationOutput {
  signals: DetectionSignal[];
  snapshot: BehaviorCorrelationSnapshot;
}

/**
 * Evaluates structural DOM behavior snapshots and correlates independent
 * URL, domain, brand, navigation, form, and iframe indicators without
 * double-counting overlapping evidence.
 */
export class BehaviorCorrelationEngine {
  evaluate(input: BehaviorCorrelationInput): BehaviorCorrelationOutput {
    const telemetry = input.behaviorTelemetry ?? input.pageSignals?.behavior ?? null;
    if (!telemetry) {
      return {
        signals: [],
        snapshot: {
          evaluated: false,
          correlatedFindingCount: 0,
          summary: 'No behavioral DOM telemetry available for correlation.',
        },
      };
    }

    const signals: DetectionSignal[] = [];
    const { forms, iframes, resources, navigation } = telemetry;

    // Derive atomic behavioral signals from telemetry snapshot cleanly
    if (forms.crossRegistrableDomainFormCount > 0 && forms.passwordFormCount > 0) {
      signals.push({
        id: 'behavior-password-external-form',
        moduleId: 'page-signals',
        category: 'dom-structure',
        severity: 'high',
        confidence: 88,
        dedupeKey: 'behavior-password-form-risk',
        weight: 0.95,
        scoreImpact: 80,
        title: 'Password form submits to unrelated external domain',
        explanation:
          'A form containing a password field targets a different registrable domain than the active page.',
        evidence: {
          passwordFormCount: forms.passwordFormCount,
          crossRegistrableDomainFormCount: forms.crossRegistrableDomainFormCount,
        },
      });
    } else if (forms.crossRegistrableDomainFormCount > 0) {
      signals.push({
        id: 'behavior-cross-domain-form',
        moduleId: 'page-signals',
        category: 'dom-structure',
        severity: 'low',
        confidence: 55,
        dedupeKey: 'behavior-cross-domain-form',
        weight: 0.3,
        scoreImpact: 24,
        title: 'Form submits to external domain',
        explanation:
          'A non-password form targets a different registrable domain than the active page.',
        evidence: {
          crossRegistrableDomainFormCount: forms.crossRegistrableDomainFormCount,
        },
      });
    }

    if (forms.httpFormActionCount > 0 && !input.isLoopbackHost) {
      const hasPassword = forms.passwordFormCount > 0;
      signals.push({
        id: hasPassword ? 'behavior-password-http-form' : 'behavior-http-form',
        moduleId: 'page-signals',
        category: 'dom-structure',
        severity: hasPassword ? 'high' : 'low',
        confidence: hasPassword ? 90 : 52,
        dedupeKey: hasPassword ? 'behavior-password-http' : 'behavior-http-form',
        weight: hasPassword ? 0.9 : 0.28,
        scoreImpact: hasPassword ? 76 : 20,
        title: hasPassword
          ? 'Password form submits over unencrypted HTTP'
          : 'Form submits over unencrypted HTTP',
        explanation:
          'Form submission targets an unencrypted http:// URL.',
        evidence: {
          httpFormActionCount: forms.httpFormActionCount,
          hasPassword,
        },
      });
    }

    if (forms.unusualFormActionCount > 0) {
      signals.push({
        id: 'behavior-unusual-form-action',
        moduleId: 'page-signals',
        category: 'dom-structure',
        severity: 'medium',
        confidence: 70,
        dedupeKey: 'behavior-unusual-form-action',
        weight: 0.6,
        scoreImpact: 45,
        title: 'Unusual non-HTTP form action scheme',
        explanation:
          'One or more forms specify a javascript: or data: action URI.',
        evidence: { unusualFormActionCount: forms.unusualFormActionCount },
      });
    }

    if (iframes.hiddenThirdPartyIframeCount > 0) {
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
        explanation: `Detected ${iframes.hiddenThirdPartyIframeCount} hidden iframe(s) loading content from a third-party origin (common in analytics, OAuth, or Turnstile widgets; high risk only when paired with credential/brand anomalies).`,
        evidence: {
          hiddenThirdPartyIframeCount: iframes.hiddenThirdPartyIframeCount,
        },
      });
    }

    if (iframes.suspiciousSchemeIframeCount > 0) {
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
          'An iframe uses a javascript: or data: URI instead of an HTTP(S) origin.',
        evidence: {
          suspiciousSchemeIframeCount: iframes.suspiciousSchemeIframeCount,
        },
      });
    }

    if (resources.mixedContentResourceCount > 0) {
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
        explanation: `Detected ${resources.mixedContentResourceCount} active HTTP script/iframe resource(s) on an HTTPS page.`,
        evidence: {
          mixedContentResourceCount: resources.mixedContentResourceCount,
        },
      });
    }

    const evasion = telemetry.evasion;
    if (evasion?.titleBrandMismatchCandidate) {
      const hasPassword = forms.passwordFormCount > 0;
      signals.push({
        id: 'behavior-title-brand-mismatch',
        moduleId: 'page-signals',
        category: 'brand',
        severity: hasPassword ? 'high' : 'medium',
        confidence: hasPassword ? 86 : 68,
        dedupeKey: `title-brand-mismatch:${evasion.titleBrandMismatchCandidate.toLowerCase()}`,
        weight: hasPassword ? 0.85 : 0.55,
        scoreImpact: hasPassword ? 74 : 44,
        title: `Page title references ${evasion.titleBrandMismatchCandidate} login on unrelated host`,
        explanation: `Structural page title and login form structure reference "${evasion.titleBrandMismatchCandidate}" while hosted on a different domain.`,
        evidence: {
          brand: evasion.titleBrandMismatchCandidate,
          hasPassword,
        },
      });
    }

    if ((evasion?.transparentOverlayCount ?? 0) > 0) {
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
        explanation: `Detected ${evasion?.transparentOverlayCount ?? 0} transparent full-viewport overlay element(s) on a form page.`,
        evidence: { transparentOverlayCount: evasion?.transparentOverlayCount ?? 0 },
      });
    }

    if ((evasion?.blobOrDataFormCount ?? 0) > 0) {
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
        explanation: 'A form specifies a blob: or data: URI destination to obscure submission handling.',
        evidence: { blobOrDataFormCount: evasion?.blobOrDataFormCount ?? 0 },
      });
    }

    if (evasion?.clipboardHijackDetected) {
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
        explanation: 'A password form page defines inline clipboard interception attributes.',
        evidence: { hasPassword: forms.passwordFormCount > 0 },
      });
    }

    if (evasion?.formActionRewritten) {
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
        explanation: 'A script modified a form action attribute dynamically after initial rendering.',
        evidence: { formActionRewritten: true },
      });
    }

    // Cross-module behavioral correlation rules
    const hasBrandSuspicion = input.existingSignals.some(
      (s) => s.category === 'brand' && s.severity !== 'info',
    );
    const hasUrlOrDomainSuspicion = input.existingSignals.some(
      (s) =>
        (s.category === 'url' || s.category === 'domain') &&
        s.severity !== 'info',
    );
    const hasRapidNav = Boolean(navigation?.rapidNavigationDetected);

    let correlatedFindingCount = 0;

    if (
      forms.passwordFormCount > 0 &&
      forms.crossRegistrableDomainFormCount > 0 &&
      (hasBrandSuspicion ||
        hasUrlOrDomainSuspicion ||
        hasRapidNav ||
        resources.mixedContentResourceCount > 0 ||
        iframes.hiddenThirdPartyIframeCount > 0)
    ) {
      correlatedFindingCount += 1;
      signals.push({
        id: 'behavior-correlated-credential-harvest',
        moduleId: 'page-signals',
        category: 'dom-structure',
        severity: 'high',
        confidence: 95,
        dedupeKey: 'behavior-password-form-risk',
        weight: 1,
        scoreImpact: 92,
        title: 'Correlated credential-harvesting behavior pattern',
        explanation:
          'A password form submitting to an external registrable domain co-occurs with hidden third-party iframe, suspicious URL, domain, brand, or redirect indicators.',
        evidence: {
          hasBrandSuspicion,
          hasUrlOrDomainSuspicion,
          hasRapidNav,
          hiddenThirdPartyIframeCount: iframes.hiddenThirdPartyIframeCount,
          crossRegistrableDomainFormCount: forms.crossRegistrableDomainFormCount,
        },
      });
    }

    if (
      forms.passwordFormCount > 0 &&
      iframes.hiddenThirdPartyIframeCount > 0 &&
      (hasBrandSuspicion ||
        hasUrlOrDomainSuspicion ||
        forms.crossRegistrableDomainFormCount > 0)
    ) {
      correlatedFindingCount += 1;
      signals.push({
        id: 'behavior-correlated-hidden-iframe-auth',
        moduleId: 'page-signals',
        category: 'dom-structure',
        severity: 'high',
        confidence: 88,
        dedupeKey: 'behavior-hidden-iframe',
        weight: 0.9,
        scoreImpact: 82,
        title: 'Password page contains hidden third-party iframe under suspicious context',
        explanation:
          'Hidden external iframe activity co-occurs with a password form on a domain exhibiting brand or structural anomalies.',
        evidence: {
          passwordFormCount: forms.passwordFormCount,
          hiddenThirdPartyIframeCount: iframes.hiddenThirdPartyIframeCount,
        },
      });
    }

    if (
      forms.dynamicallyInsertedFormCount > 0 &&
      forms.passwordFormCount > 0 &&
      (hasBrandSuspicion || forms.crossRegistrableDomainFormCount > 0 || hasRapidNav)
    ) {
      correlatedFindingCount += 1;
      signals.push({
        id: 'behavior-correlated-dynamic-phish',
        moduleId: 'page-signals',
        category: 'dom-structure',
        severity: 'high',
        confidence: 84,
        dedupeKey: 'behavior-dynamic-password-form',
        weight: 0.85,
        scoreImpact: 76,
        title: 'Dynamically injected password form in suspicious context',
        explanation:
          'A password form was dynamically inserted after load alongside external submission, redirect, or brand impersonation indicators.',
        evidence: {
          dynamicallyInsertedFormCount: forms.dynamicallyInsertedFormCount,
          hasBrandSuspicion,
          hasRapidNav,
        },
      });
    }

    const summary =
      correlatedFindingCount > 0
        ? `Correlated ${correlatedFindingCount} high-confidence behavioral pattern(s) across DOM, navigation, and identity signals.`
        : signals.length > 0
          ? `Observed ${signals.length} behavioral DOM indicator(s); no multi-factor attack correlation triggered.`
          : 'Behavioral DOM inspection completed with no suspicious activity patterns.';

    return {
      signals,
      snapshot: {
        evaluated: true,
        correlatedFindingCount,
        summary,
      },
    };
  }
}
