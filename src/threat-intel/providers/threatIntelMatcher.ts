import { parseDomainStructure } from '@/analysis/domain/publicSuffix';
import type { ThreatMatchType } from '@/shared/types';
import { parseUrlSafely } from '@/shared/urlUtils';
import type { ThreatLookupRequest } from '../provider';
import type { ParsedFeedIndicator } from './feedParser';

export interface ThreatCacheMatch {
  matchType: ThreatMatchType;
  indicator: ParsedFeedIndicator | null;
}

/**
 * Matches a lookup request against locally cached indicators.
 * Distinguishes exact URL matches from domain-level matches so a domain-only
 * hit is never mislabeled as an exact URL match.
 */
export function matchAgainstCachedFeed(
  request: ThreatLookupRequest,
  indicators: ParsedFeedIndicator[],
): ThreatCacheMatch {
  if (indicators.length === 0) {
    return { matchType: 'none', indicator: null };
  }

  const parsedTarget = parseUrlSafely(request.sanitizedUrl);
  const normalizedTargetUrl = parsedTarget ? stripFragmentAndAuth(parsedTarget) : '';
  const targetWithoutQuery = parsedTarget ? stripQueryAndFragment(parsedTarget) : '';
  const targetHost = request.hostname.toLowerCase().replace(/\.+$/, '');
  const targetDomain = parseDomainStructure(targetHost).registrableDomain || targetHost;

  // 1. Exact URL check (highest precision)
  if (normalizedTargetUrl) {
    for (const indicator of indicators) {
      if (
        indicator.normalizedUrl === normalizedTargetUrl ||
        (targetWithoutQuery === normalizedTargetUrl &&
          indicator.urlWithoutQuery === targetWithoutQuery)
      ) {
        return { matchType: 'exact_url', indicator };
      }
    }
  }

  // 2. Hostname / registrable domain match (clearly labeled as domain match)
  for (const indicator of indicators) {
    if (
      indicator.hostname === targetHost ||
      (targetDomain && indicator.registrableDomain === targetDomain)
    ) {
      return { matchType: 'domain', indicator };
    }
  }

  return { matchType: 'none', indicator: null };
}

function stripFragmentAndAuth(url: URL): string {
  const clone = new URL(url.toString());
  clone.username = '';
  clone.password = '';
  clone.hash = '';
  return clone.toString();
}

function stripQueryAndFragment(url: URL): string {
  const clone = new URL(url.toString());
  clone.username = '';
  clone.password = '';
  clone.hash = '';
  clone.search = '';
  return clone.toString();
}
