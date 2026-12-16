import { INSPECTABLE_PROTOCOLS } from './constants';
import type { TransportProtocol } from './types';

export function parseUrlSafely(rawUrl: string): URL | null {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return null;
  }
  try {
    return new URL(rawUrl);
  } catch {
    return null;
  }
}

export function isInspectableUrl(rawUrl: string): boolean {
  const parsed = parseUrlSafely(rawUrl);
  if (!parsed) {
    return false;
  }
  return INSPECTABLE_PROTOCOLS.has(parsed.protocol);
}

export function getTransportProtocol(url: URL): TransportProtocol {
  if (url.protocol === 'https:') {
    return 'https';
  }
  if (url.protocol === 'http:') {
    return 'http';
  }
  return 'other';
}

/**
 * Strips embedded credentials, hash fragments, and (when enabled) query
 * parameters before storing or passing URLs between components.
 */
export function sanitizeUrlForPrivacy(
  rawUrl: string,
  stripQueryParams: boolean,
): string {
  const parsed = parseUrlSafely(rawUrl);
  if (!parsed) {
    return rawUrl;
  }
  parsed.username = '';
  parsed.password = '';
  parsed.hash = '';
  if (stripQueryParams) {
    parsed.search = '';
  }
  return parsed.toString();
}

const DOMAIN_REGEX = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export function normalizeDomainInput(input: string): string | null {
  const trimmed = input.trim().toLowerCase();
  if (!trimmed) {
    return null;
  }

  let candidate = trimmed;
  if (candidate.includes('://')) {
    const parsed = parseUrlSafely(candidate);
    if (!parsed) {
      return null;
    }
    candidate = parsed.hostname.toLowerCase();
  } else {
    candidate = candidate.split('/')[0] ?? '';
    candidate = candidate.split(':')[0] ?? '';
  }

  candidate = candidate.replace(/\.+$/, '');
  if (!DOMAIN_REGEX.test(candidate)) {
    return null;
  }
  return candidate;
}
