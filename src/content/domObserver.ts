import { analyzePageEvasion } from '@/behavior/evasionAnalyzer';
import { analyzeFormSecurity } from '@/behavior/formAnalyzer';
import {
  analyzeIframeSecurity,
  isIframeStructurallyHidden,
} from '@/behavior/iframeAnalyzer';
import { analyzeExternalResources } from '@/behavior/resourceAnalyzer';
import type { PageSignals } from '@/shared/types';
import { getTransportProtocol, parseUrlSafely } from '@/shared/urlUtils';

export interface DynamicObservationCounts {
  dynamicallyInsertedFormCount: number;
  dynamicPasswordFormDetected: boolean;
  dynamicallyInsertedIframeCount: number;
  dynamicHiddenIframeDetected: boolean;
  formActionRewritten?: boolean;
}

/**
 * Extracts strictly non-sensitive structural DOM counts and behavioral telemetry
 * from the active page. Never reads input values, passwords, cookies, or page text.
 */
export function extractPageSignals(
  doc: Document,
  rawUrl: string,
  dynamicCounts: DynamicObservationCounts = {
    dynamicallyInsertedFormCount: 0,
    dynamicPasswordFormDetected: false,
    dynamicallyInsertedIframeCount: 0,
    dynamicHiddenIframeDetected: false,
  },
): PageSignals {
  const parsedPageUrl = parseUrlSafely(rawUrl);
  const pageOrigin = parsedPageUrl ? parsedPageUrl.origin : '';
  const protocol = parsedPageUrl ? getTransportProtocol(parsedPageUrl) : 'other';

  const formAnalysis = analyzeFormSecurity(
    doc,
    rawUrl,
    dynamicCounts.dynamicallyInsertedFormCount,
    dynamicCounts.dynamicPasswordFormDetected,
  );
  const iframeAnalysis = analyzeIframeSecurity(
    doc,
    rawUrl,
    dynamicCounts.dynamicallyInsertedIframeCount,
    dynamicCounts.dynamicHiddenIframeDetected,
  );
  const resourceAnalysis = analyzeExternalResources(doc, rawUrl);
  const evasionAnalysis = analyzePageEvasion(doc, rawUrl, {
    formActionRewritten: Boolean(dynamicCounts.formActionRewritten),
  });

  const links = Array.from(doc.querySelectorAll('a[href]'));
  let externalLinkCount = 0;
  for (const link of links) {
    const href = link.getAttribute('href')?.trim();
    if (!href || href.startsWith('#') || href.startsWith('mailto:') || href.startsWith('tel:')) {
      continue;
    }
    try {
      const resolved = new URL(href, parsedPageUrl?.href ?? rawUrl);
      if (
        (resolved.protocol === 'http:' || resolved.protocol === 'https:') &&
        pageOrigin &&
        resolved.origin !== pageOrigin
      ) {
        externalLinkCount += 1;
      }
    } catch {
      // Ignore malformed hrefs
    }
  }

  return {
    origin: pageOrigin,
    protocol,
    collectedAt: Date.now(),
    formCount: formAnalysis.snapshot.totalForms,
    hasPasswordInput: formAnalysis.snapshot.passwordFormCount > 0,
    externalFormActionCount: formAnalysis.snapshot.externalFormActionCount,
    iframeCount: iframeAnalysis.snapshot.totalIframes,
    hiddenIframeCount: iframeAnalysis.snapshot.hiddenIframeCount,
    externalLinkCount,
    totalLinkCount: links.length,
    behavior: {
      forms: formAnalysis.snapshot,
      iframes: iframeAnalysis.snapshot,
      resources: resourceAnalysis.snapshot,
      evasion: evasionAnalysis.snapshot,
    },
    note: 'Structural DOM telemetry only. No form values, passwords, cookies, or page contents are collected.',
  };
}

export interface DynamicDomMonitorOptions {
  doc: Document;
  getUrl: () => string;
  onSignalsChanged: (signals: PageSignals) => void;
  debounceMs?: number;
  minIntervalMs?: number;
  maxRescansPerRoute?: number;
}

/**
 * Incremental MutationObserver wrapper with debouncing, cooldown rate-limiting,
 * SPA route-change awareness, and deterministic cleanup.
 */
export class DynamicDomMonitor {
  private observer: MutationObserver | null = null;
  private debounceTimer: ReturnType<typeof setTimeout> | null = null;
  private lastEmitAt = 0;
  private routeRescanCount = 0;
  private lastUrl = '';
  private stopped = false;

  private dynamicCounts: DynamicObservationCounts = {
    dynamicallyInsertedFormCount: 0,
    dynamicPasswordFormDetected: false,
    dynamicallyInsertedIframeCount: 0,
    dynamicHiddenIframeDetected: false,
    formActionRewritten: false,
  };

  private readonly debounceMs: number;
  private readonly minIntervalMs: number;
  private readonly maxRescansPerRoute: number;

  private readonly handleRouteEvent = (): void => {
    this.checkRouteChangeAndSchedule();
  };

  constructor(private readonly options: DynamicDomMonitorOptions) {
    this.debounceMs = options.debounceMs ?? 400;
    this.minIntervalMs = options.minIntervalMs ?? 1500;
    this.maxRescansPerRoute = options.maxRescansPerRoute ?? 10;
    this.lastUrl = options.getUrl();
  }

  getDynamicCounts(): DynamicObservationCounts {
    return { ...this.dynamicCounts };
  }

  start(): void {
    if (this.observer || this.stopped) {
      return;
    }

    const target = this.options.doc.documentElement ?? this.options.doc.body;
    if (!target || typeof MutationObserver === 'undefined') {
      return;
    }

    this.observer = new MutationObserver((mutations) => {
      let relevantChange = false;

      for (const mutation of mutations) {
        if (
          mutation.type === 'attributes' &&
          mutation.attributeName === 'action' &&
          mutation.target.nodeType === 1 &&
          (mutation.target as Element).tagName.toLowerCase() === 'form'
        ) {
          this.dynamicCounts.formActionRewritten = true;
          relevantChange = true;
          continue;
        }
        if (mutation.type !== 'childList' || mutation.addedNodes.length === 0) {
          continue;
        }
        for (const node of Array.from(mutation.addedNodes)) {
          if (node.nodeType !== 1) {
            continue;
          }
          const el = node as Element;
          // Ignore PhishGuard's own shadow-host warning banner
          if (el.hasAttribute('data-phishguard-host')) {
            continue;
          }

          if (this.inspectAddedSubtree(el)) {
            relevantChange = true;
          }
        }
      }

      const currentUrl = this.options.getUrl();
      if (currentUrl !== this.lastUrl) {
        this.resetRouteBudget(currentUrl);
        relevantChange = true;
      }

      if (relevantChange) {
        this.scheduleDebouncedEmit();
      }
    });

    this.observer.observe(target, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['action'],
    });

    if (typeof window !== 'undefined') {
      window.addEventListener('popstate', this.handleRouteEvent);
      window.addEventListener('hashchange', this.handleRouteEvent);
    }
  }

  stop(): void {
    this.stopped = true;
    if (this.observer) {
      this.observer.disconnect();
      this.observer = null;
    }
    if (this.debounceTimer !== null) {
      clearTimeout(this.debounceTimer);
      this.debounceTimer = null;
    }
    if (typeof window !== 'undefined') {
      window.removeEventListener('popstate', this.handleRouteEvent);
      window.removeEventListener('hashchange', this.handleRouteEvent);
    }
  }

  private inspectAddedSubtree(el: Element): boolean {
    let relevant = false;
    const tag = el.tagName.toLowerCase();

    if (tag === 'form') {
      this.dynamicCounts.dynamicallyInsertedFormCount += 1;
      if (el.querySelector('input[type="password"]') !== null) {
        this.dynamicCounts.dynamicPasswordFormDetected = true;
      }
      relevant = true;
    } else {
      const nestedForms = el.querySelectorAll('form');
      if (nestedForms.length > 0) {
        this.dynamicCounts.dynamicallyInsertedFormCount += nestedForms.length;
        for (const form of Array.from(nestedForms)) {
          if (form.querySelector('input[type="password"]') !== null) {
            this.dynamicCounts.dynamicPasswordFormDetected = true;
          }
        }
        relevant = true;
      } else if (
        (tag === 'input' && el.getAttribute('type')?.toLowerCase() === 'password') ||
        el.querySelector('input[type="password"]') !== null
      ) {
        this.dynamicCounts.dynamicPasswordFormDetected = true;
        relevant = true;
      }
    }

    if (tag === 'iframe') {
      this.dynamicCounts.dynamicallyInsertedIframeCount += 1;
      if (isIframeStructurallyHidden(el as HTMLIFrameElement)) {
        this.dynamicCounts.dynamicHiddenIframeDetected = true;
      }
      relevant = true;
    } else {
      const nestedIframes = el.querySelectorAll('iframe');
      if (nestedIframes.length > 0) {
        this.dynamicCounts.dynamicallyInsertedIframeCount += nestedIframes.length;
        for (const frame of Array.from(nestedIframes)) {
          if (isIframeStructurallyHidden(frame)) {
            this.dynamicCounts.dynamicHiddenIframeDetected = true;
          }
        }
        relevant = true;
      }
    }

    if (tag === 'script' || tag === 'link') {
      relevant = true;
    }

    return relevant;
  }

  private resetRouteBudget(newUrl: string): void {
    this.lastUrl = newUrl;
    this.routeRescanCount = 0;
  }

  private checkRouteChangeAndSchedule(): void {
    const currentUrl = this.options.getUrl();
    if (currentUrl !== this.lastUrl) {
      this.resetRouteBudget(currentUrl);
      this.scheduleDebouncedEmit();
    }
  }

  private scheduleDebouncedEmit(): void {
    if (this.stopped || this.routeRescanCount >= this.maxRescansPerRoute) {
      return;
    }

    if (this.debounceTimer !== null) {
      clearTimeout(this.debounceTimer);
    }

    const now = Date.now();
    const elapsedSinceLast = now - this.lastEmitAt;
    const delay =
      this.lastEmitAt > 0 && elapsedSinceLast < this.minIntervalMs
        ? Math.max(this.debounceMs, this.minIntervalMs - elapsedSinceLast)
        : this.debounceMs;

    this.debounceTimer = setTimeout(() => {
      this.debounceTimer = null;
      if (this.stopped || this.routeRescanCount >= this.maxRescansPerRoute) {
        return;
      }
      this.lastEmitAt = Date.now();
      this.routeRescanCount += 1;
      const signals = extractPageSignals(
        this.options.doc,
        this.options.getUrl(),
        this.dynamicCounts,
      );
      this.options.onSignalsChanged(signals);
    }, delay);
  }
}
