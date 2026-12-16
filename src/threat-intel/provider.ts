import type {
  DetectionSignal,
  FeedFreshness,
  ModuleLifecycleState,
  ThreatMatchType,
  ThreatProviderStatus,
  ThreatReputationVerdict,
} from '@/shared/types';

export interface ThreatLookupRequest {
  sanitizedUrl: string;
  hostname: string;
}

export type ThreatMatchStatus = 'unconfigured' | 'no_match' | 'matched' | 'error';

export interface ThreatLookupResult {
  providerId: string;
  providerName: string;
  status: ThreatMatchStatus;
  reputation?: ThreatReputationVerdict;
  matchType?: ThreatMatchType;
  freshness?: FeedFreshness;
  feedTimestamp?: number | null;
  lookupTimestamp?: number;
  signals: DetectionSignal[];
  note: string;
}

export interface ThreatIntelProvider {
  readonly id: string;
  readonly name: string;
  readonly requiresApiKey: boolean;
  readonly lifecycle: ModuleLifecycleState;
  readonly privacyMode: string;
  readonly description: string;
  isConfigured(): Promise<boolean>;
  getStatus(): Promise<ThreatProviderStatus>;
  lookup(request: ThreatLookupRequest): Promise<ThreatLookupResult>;
  refresh?(force?: boolean): Promise<ThreatProviderStatus>;
  clearCache?(): Promise<void>;
}
