import { isLoopbackAddress, parseDomainStructure } from '@/analysis/domain/publicSuffix';
import type { DetectionSignal, FormSecuritySnapshot } from '@/shared/types';
import { parseUrlSafely } from '@/shared/urlUtils';

export interface FormAnalysisOutput {
  snapshot: FormSecuritySnapshot;
  signals: DetectionSignal[];
  dynamicPasswordFormDetected: boolean;
}

const UNUSUAL_SCHEME_REGEX = /^(?:javascript|data|vbscript):/i;

/**
 * Inspects structural <form> attributes and resolved action destinations.
 * Strictly never reads input values, password contents, cookies, or tokens.
 */
export function analyzeFormSecurity(
  doc: Document,
  rawPageUrl: string,
  dynamicallyInsertedFormCount = 0,
  dynamicPasswordFormDetected = false,
): FormAnalysisOutput {
  const parsedPage = parseUrlSafely(rawPageUrl);
  const pageOrigin = parsedPage?.origin ?? '';
  const pageDomain = parseDomainStructure(parsedPage?.hostname ?? '');
  const pageIsHttps = parsedPage?.protocol === 'https:';
  const pageIsLoopback = pageDomain.isLoopbackOrLocal;

  const forms = Array.from(doc.querySelectorAll('form'));
  let passwordFormCount = 0;
  let externalFormActionCount = 0;
  let crossRegistrableDomainFormCount = 0;
  let httpFormActionCount = 0;
  let httpPasswordFormCount = 0;
  let crossDomainPasswordFormCount = 0;
  let unusualFormActionCount = 0;

  let firstExternalDestinationDomain = '';

  for (const form of forms) {
    const hasPassword = form.querySelector('input[type="password"]') !== null;
    if (hasPassword) {
      passwordFormCount += 1;
    }

    const rawAction = form.getAttribute('action')?.trim() ?? '';
    if (!rawAction || rawAction.startsWith('#')) {
      if (hasPassword && parsedPage?.protocol === 'http:' && !pageIsLoopback) {
        httpFormActionCount += 1;
        httpPasswordFormCount += 1;
      }
      continue;
    }

    if (UNUSUAL_SCHEME_REGEX.test(rawAction)) {
      unusualFormActionCount += 1;
      continue;
    }

    let resolvedAction: URL;
    try {
      resolvedAction = new URL(rawAction, parsedPage?.href ?? rawPageUrl);
    } catch {
      continue;
    }

    if (resolvedAction.protocol !== 'http:' && resolvedAction.protocol !== 'https:') {
      unusualFormActionCount += 1;
      continue;
    }

    const actionDomain = parseDomainStructure(resolvedAction.hostname);
    const isExternalOrigin = Boolean(pageOrigin && resolvedAction.origin !== pageOrigin);
    const isCrossRegistrableDomain = Boolean(
      pageDomain.registrableDomain &&
        actionDomain.registrableDomain &&
        actionDomain.registrableDomain !== pageDomain.registrableDomain,
    );

    if (isExternalOrigin) {
      externalFormActionCount += 1;
    }

    if (isCrossRegistrableDomain) {
      crossRegistrableDomainFormCount += 1;
      if (!firstExternalDestinationDomain) {
        firstExternalDestinationDomain = actionDomain.registrableDomain;
      }
      if (hasPassword) {
        crossDomainPasswordFormCount += 1;
      }
    }

    const actionIsLoopback = isLoopbackAddress(resolvedAction.hostname);
    if (resolvedAction.protocol === 'http:' && !actionIsLoopback) {
      httpFormActionCount += 1;
      if (hasPassword) {
        httpPasswordFormCount += 1;
      }
    } else if (hasPassword && !pageIsHttps && !pageIsLoopback && rawAction.startsWith('/')) {
      httpFormActionCount += 1;
      httpPasswordFormCount += 1;
    }
  }

  const signals: DetectionSignal[] = [];

  if (crossDomainPasswordFormCount > 0) {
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
      explanation: `A form containing a password field targets "${firstExternalDestinationDomain}", which is a different registrable domain from "${pageDomain.registrableDomain}".`,
      evidence: {
        crossDomainPasswordFormCount,
        destinationDomain: firstExternalDestinationDomain,
        pageDomain: pageDomain.registrableDomain,
      },
    });
  } else if (crossRegistrableDomainFormCount > 0) {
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
      explanation: `Form action submits to "${firstExternalDestinationDomain}" rather than "${pageDomain.registrableDomain}".`,
      evidence: {
        crossRegistrableDomainFormCount,
        destinationDomain: firstExternalDestinationDomain,
      },
    });
  }

  if (httpPasswordFormCount > 0) {
    signals.push({
      id: 'behavior-password-http-form',
      moduleId: 'page-signals',
      category: 'dom-structure',
      severity: 'high',
      confidence: 90,
      dedupeKey: 'behavior-password-http',
      weight: 0.9,
      scoreImpact: 76,
      title: 'Password form submits over unencrypted HTTP',
      explanation:
        'A form with a password field submits to an unencrypted http:// destination, exposing credentials in transit.',
      evidence: { httpPasswordFormCount },
    });
  } else if (httpFormActionCount > 0) {
    signals.push({
      id: 'behavior-http-form',
      moduleId: 'page-signals',
      category: 'dom-structure',
      severity: 'low',
      confidence: 52,
      dedupeKey: 'behavior-http-form',
      weight: 0.28,
      scoreImpact: 20,
      title: 'Form submits over unencrypted HTTP',
      explanation: 'A form targets an unencrypted http:// URL.',
      evidence: { httpFormActionCount },
    });
  }

  if (unusualFormActionCount > 0) {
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
        'One or more forms use a non-HTTP(S) action (e.g., javascript: or data:), which can indicate script-intercepted submissions.',
      evidence: { unusualFormActionCount },
    });
  }

  if (dynamicPasswordFormDetected && crossDomainPasswordFormCount === 0) {
    signals.push({
      id: 'behavior-dynamic-password-form',
      moduleId: 'page-signals',
      category: 'dom-structure',
      severity: 'medium',
      confidence: 65,
      dedupeKey: 'behavior-dynamic-password-form',
      weight: 0.5,
      scoreImpact: 38,
      title: 'Dynamically injected password form detected',
      explanation:
        'A form containing a password field was inserted dynamically after initial page load.',
      evidence: { dynamicallyInsertedFormCount },
    });
  }

  return {
    snapshot: {
      totalForms: forms.length,
      passwordFormCount,
      externalFormActionCount,
      crossRegistrableDomainFormCount,
      httpFormActionCount,
      unusualFormActionCount,
      dynamicallyInsertedFormCount,
    },
    signals,
    dynamicPasswordFormDetected,
  };
}
