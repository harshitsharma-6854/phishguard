import { parseDomainStructure } from './publicSuffix';
import type { DomainEnrichmentProvider, DomainEnrichmentResult } from './types';

export interface RdapProviderOptions {
  enabled?: boolean;
  timeoutMs?: number;
  cacheTtlMs?: number;
  fetchFn?: typeof fetch;
  nowFn?: () => number;
}

interface CachedRdapEntry {
  expiresAt: number;
  result: DomainEnrichmentResult;
}

const MIN_VALID_DOMAIN_YEAR_MS = Date.UTC(1985, 0, 1);
const MS_PER_DAY = 86_400_000;
const ASCII_DOMAIN_REGEX = /^(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i;

/**
 * Opt-in RDAP domain intelligence adapter.
 * Privacy guarantee: transmits ONLY the normalized registrable domain
 * (never full URLs, paths, or query strings). Treats all external RDAP payloads
 * as untrusted data and never fabricates registration dates.
 */
export class RdapDomainProvider implements DomainEnrichmentProvider {
  readonly id = 'rdap-org';
  readonly name = 'RDAP Registration Lookup';

  private readonly timeoutMs: number;
  private readonly cacheTtlMs: number;
  private readonly fetchFn: typeof fetch | undefined;
  private readonly nowFn: () => number;
  private readonly cache = new Map<string, CachedRdapEntry>();
  private configured: boolean;

  constructor(options: RdapProviderOptions = {}) {
    this.configured = options.enabled ?? false;
    this.timeoutMs = options.timeoutMs ?? 3500;
    this.cacheTtlMs = options.cacheTtlMs ?? 6 * 60 * 60 * 1000;
    this.fetchFn =
      options.fetchFn ??
      (typeof fetch === 'function'
        ? (...args: Parameters<typeof fetch>) => globalThis.fetch(...args)
        : undefined);
    this.nowFn = options.nowFn ?? (() => Date.now());
  }

  setEnabled(enabled: boolean): void {
    this.configured = enabled;
  }

  isConfigured(): boolean {
    return this.configured && Boolean(this.fetchFn);
  }

  clearCache(): void {
    this.cache.clear();
  }

  async lookupDomain(registrableDomain: string): Promise<DomainEnrichmentResult> {
    const parsed = parseDomainStructure(registrableDomain);
    const domain = parsed.registrableDomain;

    if (
      !domain ||
      parsed.isIpLiteral ||
      parsed.isLoopbackOrLocal ||
      !ASCII_DOMAIN_REGEX.test(domain)
    ) {
      return {
        providerId: this.id,
        status: 'unavailable',
        registrationDate: null,
        domainAgeDays: null,
        note: 'RDAP lookup skipped for non-public or non-ASCII domain.',
      };
    }

    const now = this.nowFn();
    const cached = this.cache.get(domain);
    if (cached && cached.expiresAt > now) {
      return cached.result;
    }

    if (!this.fetchFn) {
      return {
        providerId: this.id,
        status: 'unavailable',
        registrationDate: null,
        domainAgeDays: null,
        note: 'Fetch API unavailable in runtime.',
      };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await this.fetchFn(
        `https://rdap.org/domain/${encodeURIComponent(domain)}`,
        {
          method: 'GET',
          headers: { Accept: 'application/rdap+json, application/json' },
          signal: controller.signal,
        },
      );

      if (!response.ok) {
        const result: DomainEnrichmentResult = {
          providerId: this.id,
          status: 'unavailable',
          registrationDate: null,
          domainAgeDays: null,
          note: `RDAP registry returned HTTP ${response.status}.`,
        };
        return result;
      }

      const payload: unknown = await response.json();
      const parsedDate = extractVerifiedRegistrationDate(payload, now);

      if (!parsedDate) {
        const result: DomainEnrichmentResult = {
          providerId: this.id,
          status: 'unavailable',
          registrationDate: null,
          domainAgeDays: null,
          note: 'RDAP response did not contain a verifiable registration date.',
        };
        this.cache.set(domain, { expiresAt: now + this.cacheTtlMs, result });
        return result;
      }

      const ageDays = Math.max(
        0,
        Math.floor((now - parsedDate.epochMs) / MS_PER_DAY),
      );
      const result: DomainEnrichmentResult = {
        providerId: this.id,
        status: 'ok',
        registrationDate: parsedDate.isoString,
        domainAgeDays: ageDays,
        note: `RDAP registration date verified (${ageDays} day(s) old).`,
      };
      this.cache.set(domain, { expiresAt: now + this.cacheTtlMs, result });
      return result;
    } catch (error) {
      const isTimeout =
        error instanceof Error &&
        (error.name === 'AbortError' || error.message.toLowerCase().includes('timeout'));
      return {
        providerId: this.id,
        status: isTimeout ? 'timeout' : 'error',
        registrationDate: null,
        domainAgeDays: null,
        note: isTimeout
          ? 'RDAP lookup timed out.'
          : 'RDAP lookup failed due to a network or parsing error.',
      };
    } finally {
      clearTimeout(timer);
    }
  }
}

export function extractVerifiedRegistrationDate(
  payload: unknown,
  nowMs: number,
): { isoString: string; epochMs: number } | null {
  if (typeof payload !== 'object' || payload === null) {
    return null;
  }
  const events = (payload as Record<string, unknown>).events;
  if (!Array.isArray(events)) {
    return null;
  }

  for (const event of events) {
    if (typeof event !== 'object' || event === null) {
      continue;
    }
    const record = event as Record<string, unknown>;
    if (record.eventAction !== 'registration' || typeof record.eventDate !== 'string') {
      continue;
    }
    const trimmed = record.eventDate.trim();
    if (!trimmed) {
      continue;
    }
    const epochMs = Date.parse(trimmed);
    if (!Number.isFinite(epochMs)) {
      continue;
    }
    // Reject implausible historical or future dates
    if (epochMs < MIN_VALID_DOMAIN_YEAR_MS || epochMs > nowMs + 60_000) {
      continue;
    }
    return {
      isoString: new Date(epochMs).toISOString(),
      epochMs,
    };
  }

  return null;
}
