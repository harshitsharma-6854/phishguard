import { parseDomainStructure } from '@/analysis/domain/publicSuffix';
import type { DetectionSignal, NavigationBehaviorSnapshot } from '@/shared/types';
import { parseUrlSafely } from '@/shared/urlUtils';
import type { NavigationEventRecord } from './types';

interface RecordedNavPoint {
  registrableDomain: string;
  phase: NavigationEventRecord['phase'];
  timestamp: number;
  qualifiers: string[];
}

export interface NavigationBehaviorResult {
  snapshot: NavigationBehaviorSnapshot;
  signals: DetectionSignal[];
}

const DEFAULT_WINDOW_MS = 10_000;
const MAX_EVENTS_PER_TAB = 16;

/**
 * Analyzes observable top-level navigation behavior from chrome.webNavigation:
 * cross-domain jumps, redirect qualifiers, SPA state updates, and rapid bursts.
 * Explicitly does not claim visibility into raw HTTP Location headers.
 */
export class NavigationBehaviorAnalyzer {
  private readonly timelines = new Map<number, RecordedNavPoint[]>();

  constructor(private readonly windowMs = DEFAULT_WINDOW_MS) {}

  recordEvent(event: NavigationEventRecord): void {
    if (event.tabId < 0 || event.frameId !== 0) {
      return;
    }
    const parsed = parseUrlSafely(event.url);
    if (!parsed) {
      return;
    }

    const domain = parseDomainStructure(parsed.hostname);
    const list = this.timelines.get(event.tabId) ?? [];
    const cutoff = event.timestamp - this.windowMs;
    const pruned = list.filter((item) => item.timestamp >= cutoff);

    pruned.push({
      registrableDomain: domain.registrableDomain || parsed.hostname.toLowerCase(),
      phase: event.phase,
      timestamp: event.timestamp,
      qualifiers: event.transitionQualifiers ?? [],
    });

    if (pruned.length > MAX_EVENTS_PER_TAB) {
      pruned.splice(0, pruned.length - MAX_EVENTS_PER_TAB);
    }

    this.timelines.set(event.tabId, pruned);
  }

  clearTab(tabId: number): void {
    this.timelines.delete(tabId);
  }

  evaluateTab(tabId: number | undefined): NavigationBehaviorResult {
    if (typeof tabId !== 'number' || !this.timelines.has(tabId)) {
      return {
        snapshot: {
          observedRedirectCount: 0,
          crossDomainTransitionCount: 0,
          spaNavigationCount: 0,
          rapidNavigationDetected: false,
          lastTransitionQualifiers: [],
        },
        signals: [],
      };
    }

    const timeline = this.timelines.get(tabId) ?? [];
    let observedRedirectCount = 0;
    let crossDomainTransitionCount = 0;
    let spaNavigationCount = 0;
    let lastDomain = '';

    for (const point of timeline) {
      if (
        point.qualifiers.includes('server_redirect') ||
        point.qualifiers.includes('client_redirect')
      ) {
        observedRedirectCount += 1;
      }

      if (point.phase === 'history_state_updated') {
        spaNavigationCount += 1;
      }

      if (
        point.phase !== 'history_state_updated' &&
        lastDomain &&
        point.registrableDomain &&
        point.registrableDomain !== lastDomain
      ) {
        crossDomainTransitionCount += 1;
      }
      if (point.registrableDomain) {
        lastDomain = point.registrableDomain;
      }
    }

    const lastPoint = timeline[timeline.length - 1];
    const rapidNavigationDetected =
      observedRedirectCount >= 3 || crossDomainTransitionCount >= 4;

    const signals: DetectionSignal[] = [];
    if (rapidNavigationDetected) {
      signals.push({
        id: 'nav-rapid-redirect-chain',
        moduleId: 'url-analysis',
        category: 'url',
        severity: 'medium',
        confidence: 70,
        dedupeKey: 'nav-rapid-redirects',
        weight: 0.6,
        scoreImpact: 46,
        title: 'Rapid cross-domain or redirect chain observed',
        explanation: `Observed ${observedRedirectCount} redirect transition(s) and ${crossDomainTransitionCount} cross-domain jump(s) within ${Math.round(this.windowMs / 1000)}s.`,
        evidence: {
          observedRedirectCount,
          crossDomainTransitionCount,
          spaNavigationCount,
        },
      });
    }

    return {
      snapshot: {
        observedRedirectCount,
        crossDomainTransitionCount,
        spaNavigationCount,
        rapidNavigationDetected,
        lastTransitionQualifiers: lastPoint?.qualifiers ?? [],
      },
      signals,
    };
  }
}
