import type { FeedFreshness, ProviderHealthState } from '@/shared/types';

export interface ProviderHealthInput {
  optedIn: boolean;
  providerEnabled: boolean;
  requiresApiKey: boolean;
  hasApiKey: boolean;
  updating: boolean;
  freshness: FeedFreshness;
  lastError: string | null;
  rateLimitedUntil: number | null;
  now?: number;
}

export function computeProviderHealthState(
  input: ProviderHealthInput,
): ProviderHealthState {
  const now = input.now ?? Date.now();

  if (!input.optedIn || !input.providerEnabled) {
    return 'disabled_by_user';
  }
  if (input.requiresApiKey && !input.hasApiKey) {
    return 'not_configured';
  }
  if (input.updating) {
    return 'updating';
  }
  if (input.rateLimitedUntil !== null && now < input.rateLimitedUntil) {
    return 'temporarily_unavailable';
  }
  if (input.freshness === 'fresh') {
    return 'connected';
  }
  if (input.freshness === 'stale') {
    return 'stale';
  }
  if (input.lastError) {
    return 'error';
  }
  return 'available';
}
