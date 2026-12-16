import type { DetectionSignal, ThreatProviderStatus } from '@/shared/types';
import type {
  ThreatIntelProvider,
  ThreatLookupRequest,
  ThreatLookupResult,
} from './provider';

export interface AggregatedThreatLookup {
  results: ThreatLookupResult[];
  signals: DetectionSignal[];
  summary: string;
}

export class ThreatIntelRegistry {
  private readonly providers = new Map<string, ThreatIntelProvider>();

  register(provider: ThreatIntelProvider): void {
    this.providers.set(provider.id, provider);
  }

  listProviders(): ThreatIntelProvider[] {
    return Array.from(this.providers.values());
  }

  async getStatuses(): Promise<ThreatProviderStatus[]> {
    return Promise.all(
      this.listProviders().map((provider) => provider.getStatus()),
    );
  }

  async refreshProvider(
    providerId: string,
    force = false,
  ): Promise<ThreatProviderStatus[]> {
    const target = this.providers.get(providerId);
    if (target?.refresh) {
      await target.refresh(force);
    }
    return this.getStatuses();
  }

  async refreshAll(providerId?: string, force = true): Promise<ThreatProviderStatus[]> {
    const targets = providerId
      ? this.listProviders().filter((p) => p.id === providerId)
      : this.listProviders();

    await Promise.all(
      targets.map(async (provider) => {
        if (provider.refresh) {
          await provider.refresh(force);
        }
      }),
    );

    return this.getStatuses();
  }

  async clearCaches(providerId?: string): Promise<ThreatProviderStatus[]> {
    const targets = providerId
      ? this.listProviders().filter((p) => p.id === providerId)
      : this.listProviders();

    await Promise.all(
      targets.map(async (provider) => {
        if (provider.clearCache) {
          await provider.clearCache();
        }
      }),
    );

    return this.getStatuses();
  }

  async lookupAll(request: ThreatLookupRequest): Promise<AggregatedThreatLookup> {
    const providers = this.listProviders();
    const results: ThreatLookupResult[] = [];
    const signals: DetectionSignal[] = [];

    for (const provider of providers) {
      try {
        const configured = await provider.isConfigured();
        if (!configured) {
          results.push({
            providerId: provider.id,
            providerName: provider.name,
            status: 'unconfigured',
            reputation: 'unavailable',
            matchType: 'none',
            signals: [],
            note: 'Provider is disabled or not configured.',
          });
          continue;
        }
        const result = await provider.lookup(request);
        results.push(result);
        signals.push(...result.signals);
      } catch (error) {
        results.push({
          providerId: provider.id,
          providerName: provider.name,
          status: 'error',
          reputation: 'unavailable',
          matchType: 'none',
          signals: [],
          note: error instanceof Error ? error.message : 'Provider lookup failed.',
        });
      }
    }

    const activeCount = results.filter((r) => r.status !== 'unconfigured').length;
    const unconfiguredCount = results.length - activeCount;

    return {
      results,
      signals,
      summary: `Checked ${activeCount} configured threat-intel provider(s); ${unconfiguredCount} disabled or unconfigured.`,
    };
  }
}
