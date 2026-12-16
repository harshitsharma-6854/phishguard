import type { RdapEnrichmentStatus } from './types';

export const CLOUDFLARE_DOH_JSON_URL = 'https://cloudflare-dns.com/dns-query';

export interface DohLookupResult {
  status: Exclude<RdapEnrichmentStatus, 'disabled'>;
  resolvedIpCount: number;
  hasMx: boolean;
  nxdomain: boolean;
  note: string;
}

export interface DohProviderOptions {
  enabled: boolean;
  timeoutMs?: number;
  cacheTtlMs?: number;
  fetchFn?: typeof fetch;
  nowFn?: () => number;
  permissionCheckFn?: () => Promise<boolean>;
}

interface DohJsonResponse {
  Status?: number;
  Answer?: Array<{ type?: number; data?: string }>;
}

interface CachedDohEntry {
  result: DohLookupResult;
  expiresAt: number;
}

const DEFAULT_TIMEOUT_MS = 4000;
const DEFAULT_CACHE_TTL_MS = 15 * 60 * 1000;
const MAX_CACHE_ENTRIES = 200;

/**
 * Privacy-preserving opt-in DNS-over-HTTPS enrichment provider.
 * Transmits strictly the normalized hostname (no URL paths, query strings,
 * cookies, or user data) and caches results briefly in memory.
 */
export class DohDomainProvider {
  private readonly cache = new Map<string, CachedDohEntry>();
  private readonly fetchFn: typeof fetch | undefined;
  private readonly nowFn: () => number;
  private readonly timeoutMs: number;
  private readonly cacheTtlMs: number;

  constructor(private readonly options: DohProviderOptions) {
    this.fetchFn =
      options.fetchFn ??
      (typeof fetch === 'function'
        ? (...args: Parameters<typeof fetch>) => globalThis.fetch(...args)
        : undefined);
    this.nowFn = options.nowFn ?? (() => Date.now());
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.cacheTtlMs = options.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
  }

  isConfigured(): boolean {
    return this.options.enabled && Boolean(this.fetchFn);
  }

  async lookupHostname(rawHostname: string): Promise<DohLookupResult> {
    const hostname = rawHostname.trim().toLowerCase().replace(/\.+$/, '');
    if (!hostname) {
      return {
        status: 'unavailable',
        resolvedIpCount: 0,
        hasMx: false,
        nxdomain: false,
        note: 'Empty hostname skipped for DoH lookup.',
      };
    }

    const now = this.nowFn();
    const cached = this.cache.get(hostname);
    if (cached && now < cached.expiresAt) {
      return cached.result;
    }

    if (this.options.permissionCheckFn) {
      const granted = await this.options.permissionCheckFn();
      if (!granted) {
        return {
          status: 'unavailable',
          resolvedIpCount: 0,
          hasMx: false,
          nxdomain: false,
          note: 'Optional host permission for cloudflare-dns.com not granted.',
        };
      }
    }

    if (!this.fetchFn) {
      return {
        status: 'unavailable',
        resolvedIpCount: 0,
        hasMx: false,
        nxdomain: false,
        note: 'Fetch API unavailable in runtime.',
      };
    }

    try {
      const [aRes, mxRes] = await Promise.all([
        this.queryRecord(hostname, 'A'),
        this.queryRecord(hostname, 'MX'),
      ]);

      const resolvedIpCount = (aRes.Answer ?? []).filter(
        (ans) => ans.type === 1 && typeof ans.data === 'string' && ans.data.length > 0,
      ).length;
      const hasMx = (mxRes.Answer ?? []).some(
        (ans) => ans.type === 15 && typeof ans.data === 'string' && ans.data.length > 0,
      );
      const nxdomain = aRes.Status === 3;

      const result: DohLookupResult = {
        status: 'ok',
        resolvedIpCount,
        hasMx,
        nxdomain,
        note: nxdomain
          ? 'DoH returned NXDOMAIN for hostname.'
          : `Resolved ${resolvedIpCount} A record(s); MX=${hasMx ? 'present' : 'absent'}.`,
      };

      if (this.cache.size >= MAX_CACHE_ENTRIES) {
        const oldestKey = this.cache.keys().next().value;
        if (oldestKey) {
          this.cache.delete(oldestKey);
        }
      }
      this.cache.set(hostname, { result, expiresAt: now + this.cacheTtlMs });
      return result;
    } catch (error) {
      const timedOut = error instanceof Error && error.name === 'AbortError';
      return {
        status: timedOut ? 'timeout' : 'error',
        resolvedIpCount: 0,
        hasMx: false,
        nxdomain: false,
        note: timedOut
          ? 'DoH DNS lookup timed out cleanly.'
          : 'DoH DNS lookup failed cleanly.',
      };
    }
  }

  private async queryRecord(
    hostname: string,
    recordType: 'A' | 'MX',
  ): Promise<DohJsonResponse> {
    if (!this.fetchFn) {
      throw new Error('Fetch unavailable.');
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const url = `${CLOUDFLARE_DOH_JSON_URL}?name=${encodeURIComponent(hostname)}&type=${recordType}`;
      const response = await this.fetchFn(url, {
        method: 'GET',
        headers: { Accept: 'application/dns-json' },
        signal: controller.signal,
      });

      if (!response.ok) {
        throw new Error(`DoH HTTP ${response.status}`);
      }
      const data = (await response.json()) as unknown;
      if (!data || typeof data !== 'object') {
        throw new Error('Malformed DoH JSON response');
      }
      return data as DohJsonResponse;
    } finally {
      clearTimeout(timer);
    }
  }
}
