import { isLoopbackAddress, parseDomainStructure } from '@/analysis/domain/publicSuffix';
import { isInspectableUrl, parseUrlSafely } from '@/shared/urlUtils';

export interface ParsedFeedIndicator {
  normalizedUrl: string;
  urlWithoutQuery: string;
  hostname: string;
  registrableDomain: string;
  threat?: string;
  referenceUrl?: string;
}

export interface FeedParseResult {
  valid: boolean;
  indicators: ParsedFeedIndicator[];
  invalidCount: number;
  duplicateCount: number;
  error?: string;
}

export const DEFAULT_MAX_FEED_INDICATORS = 5000;

export function normalizeFeedUrl(rawUrl: string): ParsedFeedIndicator | null {
  const trimmed = rawUrl.trim();
  if (!trimmed || !isInspectableUrl(trimmed)) {
    return null;
  }

  const parsed = parseUrlSafely(trimmed);
  if (!parsed) {
    return null;
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  if (!hostname || isLoopbackAddress(hostname)) {
    return null;
  }

  parsed.username = '';
  parsed.password = '';
  parsed.hash = '';
  const normalizedUrl = parsed.toString();

  const noQuery = new URL(normalizedUrl);
  noQuery.search = '';
  const urlWithoutQuery = noQuery.toString();

  const domain = parseDomainStructure(hostname);
  return {
    normalizedUrl,
    urlWithoutQuery,
    hostname,
    registrableDomain: domain.registrableDomain || hostname,
  };
}

/**
 * Parses OpenPhish Community Feed plain-text format (one URL per line).
 * Rejects HTML/JSON error pages or oversized/malformed feeds.
 */
export function parseOpenPhishFeed(
  rawText: string,
  maxEntries = DEFAULT_MAX_FEED_INDICATORS,
): FeedParseResult {
  if (typeof rawText !== 'string') {
    return {
      valid: false,
      indicators: [],
      invalidCount: 0,
      duplicateCount: 0,
      error: 'Feed payload is not text.',
    };
  }

  const trimmedStart = rawText.trimStart().toLowerCase();
  if (
    trimmedStart.startsWith('<!doctype') ||
    trimmedStart.startsWith('<html') ||
    trimmedStart.startsWith('{')
  ) {
    return {
      valid: false,
      indicators: [],
      invalidCount: 0,
      duplicateCount: 0,
      error: 'Unexpected HTML or JSON payload received instead of plain-text feed.',
    };
  }

  const lines = rawText.split(/\r?\n/);
  const seen = new Set<string>();
  const indicators: ParsedFeedIndicator[] = [];
  let invalidCount = 0;
  let duplicateCount = 0;

  for (const line of lines) {
    const clean = line.trim();
    if (!clean || clean.startsWith('#')) {
      continue;
    }

    const parsed = normalizeFeedUrl(clean);
    if (!parsed) {
      invalidCount += 1;
      continue;
    }

    if (seen.has(parsed.normalizedUrl)) {
      duplicateCount += 1;
      continue;
    }

    seen.add(parsed.normalizedUrl);
    indicators.push(parsed);
    if (indicators.length >= maxEntries) {
      break;
    }
  }

  if (indicators.length === 0 && invalidCount > 0) {
    return {
      valid: false,
      indicators: [],
      invalidCount,
      duplicateCount,
      error: 'No valid HTTP/HTTPS URLs found in feed response.',
    };
  }

  return {
    valid: true,
    indicators,
    invalidCount,
    duplicateCount,
  };
}

/**
 * Parses abuse.ch URLhaus v1/urls/recent/ JSON payload.
 */
export function parseUrlhausRecentJson(
  payload: unknown,
  maxEntries = DEFAULT_MAX_FEED_INDICATORS,
): FeedParseResult {
  if (typeof payload !== 'object' || payload === null) {
    return {
      valid: false,
      indicators: [],
      invalidCount: 0,
      duplicateCount: 0,
      error: 'URLhaus payload is not a JSON object.',
    };
  }

  const record = payload as Record<string, unknown>;
  if (record.query_status !== 'ok' || !Array.isArray(record.urls)) {
    return {
      valid: false,
      indicators: [],
      invalidCount: 0,
      duplicateCount: 0,
      error: `URLhaus returned invalid or non-ok status (${String(record.query_status ?? 'unknown')}).`,
    };
  }

  const seen = new Set<string>();
  const indicators: ParsedFeedIndicator[] = [];
  let invalidCount = 0;
  let duplicateCount = 0;

  for (const item of record.urls) {
    if (typeof item !== 'object' || item === null) {
      invalidCount += 1;
      continue;
    }
    const entry = item as Record<string, unknown>;
    if (typeof entry.url !== 'string') {
      invalidCount += 1;
      continue;
    }

    const parsed = normalizeFeedUrl(entry.url);
    if (!parsed) {
      invalidCount += 1;
      continue;
    }

    if (seen.has(parsed.normalizedUrl)) {
      duplicateCount += 1;
      continue;
    }

    seen.add(parsed.normalizedUrl);
    const threat =
      typeof entry.threat === 'string' && entry.threat.trim()
        ? entry.threat.trim().slice(0, 80)
        : undefined;
    const referenceUrl =
      typeof entry.urlhaus_reference === 'string' &&
      entry.urlhaus_reference.startsWith('https://urlhaus.abuse.ch/')
        ? entry.urlhaus_reference
        : undefined;

    indicators.push({
      ...parsed,
      threat,
      referenceUrl,
    });

    if (indicators.length >= maxEntries) {
      break;
    }
  }

  return {
    valid: true,
    indicators,
    invalidCount,
    duplicateCount,
  };
}

export interface UrlhausHostLookupParsed {
  valid: boolean;
  listed: boolean;
  urlCount: number;
  activeUrlCount: number;
  threat?: string;
  referenceUrl?: string;
  error?: string;
}

/**
 * Validates abuse.ch URLhaus POST /v1/host/ JSON response.
 */
export function parseUrlhausHostResponse(payload: unknown): UrlhausHostLookupParsed {
  if (typeof payload !== 'object' || payload === null) {
    return {
      valid: false,
      listed: false,
      urlCount: 0,
      activeUrlCount: 0,
      error: 'URLhaus host lookup response is malformed.',
    };
  }

  const record = payload as Record<string, unknown>;
  if (record.query_status === 'no_results') {
    return {
      valid: true,
      listed: false,
      urlCount: 0,
      activeUrlCount: 0,
    };
  }

  if (record.query_status !== 'ok' || !Array.isArray(record.urls)) {
    return {
      valid: false,
      listed: false,
      urlCount: 0,
      activeUrlCount: 0,
      error: `URLhaus host lookup status: ${String(record.query_status ?? 'unknown')}`,
    };
  }

  const urls = record.urls.filter(
    (u): u is Record<string, unknown> => typeof u === 'object' && u !== null,
  );
  const onlineUrls = urls.filter((u) => u.url_status === 'online');
  const sample = onlineUrls[0] ?? urls[0];
  const threat =
    sample && typeof sample.threat === 'string'
      ? sample.threat.trim().slice(0, 80)
      : undefined;
  const referenceUrl =
    sample &&
    typeof sample.urlhaus_reference === 'string' &&
    sample.urlhaus_reference.startsWith('https://urlhaus.abuse.ch/')
      ? sample.urlhaus_reference
      : undefined;

  return {
    valid: true,
    listed: urls.length > 0,
    urlCount: urls.length,
    activeUrlCount: onlineUrls.length,
    threat,
    referenceUrl,
  };
}
