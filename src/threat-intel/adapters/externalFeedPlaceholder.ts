import type { ThreatProviderStatus } from '@/shared/types';
import type {
  ThreatIntelProvider,
  ThreatLookupRequest,
  ThreatLookupResult,
} from '../provider';

export interface ExternalFeedDescriptor {
  id: string;
  name: string;
  requiresApiKey: boolean;
  privacyMode: string;
  description: string;
}

/**
 * Phase 1 adapter placeholder for future public threat intelligence feeds.
 * Remains explicitly unconfigured, performs zero network requests, and never
 * emits synthetic threat matches.
 */
export class ExternalFeedPlaceholderAdapter implements ThreatIntelProvider {
  readonly id: string;
  readonly name: string;
  readonly requiresApiKey: boolean;
  readonly lifecycle = 'unconfigured' as const;
  readonly privacyMode: string;
  readonly description: string;

  constructor(descriptor: ExternalFeedDescriptor) {
    this.id = descriptor.id;
    this.name = descriptor.name;
    this.requiresApiKey = descriptor.requiresApiKey;
    this.privacyMode = descriptor.privacyMode;
    this.description = descriptor.description;
  }

  async isConfigured(): Promise<boolean> {
    return false;
  }

  async getStatus(): Promise<ThreatProviderStatus> {
    return {
      id: this.id,
      name: this.name,
      lifecycle: this.lifecycle,
      requiresApiKey: this.requiresApiKey,
      configured: false,
      privacyMode: this.privacyMode,
      description: this.description,
    };
  }

  async lookup(_request: ThreatLookupRequest): Promise<ThreatLookupResult> {
    return {
      providerId: this.id,
      providerName: this.name,
      status: 'unconfigured',
      signals: [],
      note: 'External threat feed integration is deferred to Phase 2.',
    };
  }
}
