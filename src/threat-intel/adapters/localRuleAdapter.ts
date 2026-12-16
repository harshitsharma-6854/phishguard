import type { ThreatProviderStatus } from '@/shared/types';
import type { PhishGuardRepository } from '@/storage/repository';
import type {
  ThreatIntelProvider,
  ThreatLookupRequest,
  ThreatLookupResult,
} from '../provider';

/**
 * Evaluates user-managed local allowlist and blocklist domain rules stored
 * in chrome.storage.local. Never calls external services.
 */
export class LocalRuleThreatAdapter implements ThreatIntelProvider {
  readonly id = 'local-user-rules';
  readonly name = 'Local User Allowlist / Blocklist';
  readonly requiresApiKey = false;
  readonly lifecycle = 'ready' as const;
  readonly privacyMode = '100% local storage (no network requests)';
  readonly description =
    'Evaluates domains against user-configured allowlist and blocklist entries stored locally.';

  constructor(private readonly repository: PhishGuardRepository) {}

  async isConfigured(): Promise<boolean> {
    return true;
  }

  async getStatus(): Promise<ThreatProviderStatus> {
    const settings = await this.repository.getSettings();
    const enabled = settings.localRulesEnabled;
    return {
      id: this.id,
      name: this.name,
      lifecycle: enabled ? this.lifecycle : 'disabled',
      requiresApiKey: this.requiresApiKey,
      configured: enabled,
      enabled,
      healthState: enabled ? 'connected' : 'disabled_by_user',
      privacyMode: this.privacyMode,
      description: this.description,
    };
  }

  async lookup(request: ThreatLookupRequest): Promise<ThreatLookupResult> {
    const hostname = request.hostname.toLowerCase();
    const rules = await this.repository.getRules();

    if (matchesDomainList(hostname, rules.blocklist)) {
      return {
        providerId: this.id,
        providerName: this.name,
        status: 'matched',
        signals: [
          {
            id: 'local-blocklist-match',
            moduleId: 'threat-intel',
            category: 'threat-intel',
            severity: 'high',
            confidence: 100,
            weight: 1,
            scoreImpact: 90,
            title: 'Domain matches user blocklist',
            explanation: `The domain "${hostname}" was explicitly added to your local PhishGuard blocklist.`,
            evidence: { hostname, list: 'blocklist' },
          },
        ],
        note: 'Matched user-configured local blocklist.',
      };
    }

    if (matchesDomainList(hostname, rules.allowlist)) {
      return {
        providerId: this.id,
        providerName: this.name,
        status: 'matched',
        signals: [
          {
            id: 'local-allowlist-match',
            moduleId: 'threat-intel',
            category: 'threat-intel',
            severity: 'info',
            confidence: 100,
            weight: 0.2,
            scoreImpact: 0,
            title: 'Domain matches user allowlist',
            explanation: `The domain "${hostname}" is present in your local PhishGuard allowlist.`,
            evidence: { hostname, list: 'allowlist' },
          },
        ],
        note: 'Matched user-configured local allowlist.',
      };
    }

    return {
      providerId: this.id,
      providerName: this.name,
      status: 'no_match',
      signals: [],
      note: 'No user-defined allowlist or blocklist rule matched this domain.',
    };
  }
}

export function matchesDomainList(hostname: string, domains: string[]): boolean {
  return domains.some(
    (entry) => hostname === entry || hostname.endsWith(`.${entry}`),
  );
}
