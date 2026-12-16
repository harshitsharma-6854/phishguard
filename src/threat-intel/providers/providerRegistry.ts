import type { PhishGuardRepository } from '@/storage/repository';
import type { StorageAreaAdapter } from '@/storage/storageAdapter';
import { LocalRuleThreatAdapter } from '../adapters/localRuleAdapter';
import { ThreatIntelRegistry } from '../registry';
import { ThreatFeedCacheStore } from './feedCache';
import { OpenPhishAdapter } from './openPhishAdapter';
import { UrlhausAdapter } from './urlhausAdapter';

export interface ProviderRegistryOptions {
  repository: PhishGuardRepository;
  storageAdapter: StorageAreaAdapter;
  fetchFn?: typeof fetch;
  nowFn?: () => number;
  allowUrlhausLiveHostLookup?: boolean;
  permissionCheckFn?: (originPattern: string) => Promise<boolean>;
}

export function createThreatIntelRegistry(
  options: ProviderRegistryOptions,
): { registry: ThreatIntelRegistry; cacheStore: ThreatFeedCacheStore } {
  const cacheStore = new ThreatFeedCacheStore(options.storageAdapter);
  const registry = new ThreatIntelRegistry();

  registry.register(new LocalRuleThreatAdapter(options.repository));
  registry.register(
    new OpenPhishAdapter({
      repository: options.repository,
      cacheStore,
      fetchFn: options.fetchFn,
      nowFn: options.nowFn,
      permissionCheckFn: options.permissionCheckFn
        ? () => options.permissionCheckFn!('https://openphish.com/*')
        : undefined,
    }),
  );
  registry.register(
    new UrlhausAdapter({
      repository: options.repository,
      cacheStore,
      fetchFn: options.fetchFn,
      nowFn: options.nowFn,
      allowLiveHostLookup: options.allowUrlhausLiveHostLookup ?? false,
      permissionCheckFn: options.permissionCheckFn
        ? () => options.permissionCheckFn!('https://urlhaus-api.abuse.ch/*')
        : undefined,
    }),
  );

  return { registry, cacheStore };
}
