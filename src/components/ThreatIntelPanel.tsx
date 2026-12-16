import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Database,
  ExternalLink,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import type {
  ExtensionSettings,
  ProviderHealthState,
  ThreatProviderStatus,
} from '@/shared/types';
import { Badge, type BadgeTone } from './Badge';
import { Card } from './Card';
import { formatTimestamp } from './verdictMeta';

interface ThreatIntelPanelProps {
  providers: ThreatProviderStatus[];
  settings: ExtensionSettings;
  refreshing: boolean;
  onRefreshAll: () => void;
  onRefreshProvider: (providerId: string) => void;
  onClearCaches: (providerId?: string) => void;
}

export function getHealthBadgeMeta(state?: ProviderHealthState): {
  label: string;
  tone: BadgeTone;
} {
  switch (state) {
    case 'connected':
      return { label: 'Connected', tone: 'success' };
    case 'available':
      return { label: 'Available', tone: 'info' };
    case 'updating':
      return { label: 'Updating', tone: 'info' };
    case 'stale':
      return { label: 'Stale', tone: 'warning' };
    case 'temporarily_unavailable':
      return { label: 'Temporarily Unavailable', tone: 'warning' };
    case 'error':
      return { label: 'Error', tone: 'danger' };
    case 'not_configured':
      return { label: 'Not Configured', tone: 'neutral' };
    case 'disabled_by_user':
    default:
      return { label: 'Disabled by User', tone: 'neutral' };
  }
}

export function ThreatIntelPanel({
  providers,
  settings,
  refreshing,
  onRefreshAll,
  onRefreshProvider,
  onClearCaches,
}: ThreatIntelPanelProps) {
  return (
    <Card
      code="THREAT INTEL // PROVIDERS"
      title="Threat Intelligence Providers"
      subtitle="Opt-in external feeds use local caching first. Local URL, domain, brand, and DOM analysis run independently offline."
      action={
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={refreshing || !settings.externalThreatIntelOptIn}
            onClick={onRefreshAll}
            className="inline-flex items-center gap-1.5 rounded bg-primary px-3 py-1.5 text-xs font-semibold text-[#04140D] transition-colors hover:bg-[#34D399] disabled:cursor-not-allowed disabled:opacity-50"
          >
            <RefreshCw aria-hidden="true" className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            {refreshing ? 'Refreshing…' : 'Refresh Feeds'}
          </button>
          <button
            type="button"
            onClick={() => onClearCaches()}
            className="inline-flex items-center gap-1.5 rounded border border-outline-variant bg-surface-container-high px-3 py-1.5 text-xs font-semibold text-on-surface transition-colors hover:bg-surface-container-highest"
          >
            <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />
            Clear Cache
          </button>
        </div>
      }
    >
      {!settings.externalThreatIntelOptIn && (
        <div className="mb-4 rounded-sm border border-outline-variant bg-surface-container-lowest px-3.5 py-2.5 text-xs text-on-surface-variant">
          External threat intelligence is currently{' '}
          <strong className="text-on-surface">Disabled by User</strong>. Enable opt-in external feeds in Settings to download public phishing or malware caches.
        </div>
      )}

      <div className="divide-y divide-outline-variant border border-outline-variant bg-surface-container-lowest">
        {providers.map((provider) => {
          const health = getHealthBadgeMeta(provider.healthState);
          const isExternal = provider.id !== 'local-user-rules';

          return (
            <div key={provider.id} className="p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="max-w-2xl space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="font-headline text-sm font-semibold text-on-surface">
                      {provider.name}
                    </h3>
                    <Badge tone={health.tone}>
                      {provider.healthState === 'connected' ? (
                        <CheckCircle2 aria-hidden="true" className="h-3 w-3" />
                      ) : provider.healthState === 'error' ? (
                        <ShieldAlert aria-hidden="true" className="h-3 w-3" />
                      ) : provider.healthState === 'stale' ||
                        provider.healthState === 'temporarily_unavailable' ? (
                        <AlertTriangle aria-hidden="true" className="h-3 w-3" />
                      ) : (
                        <Database aria-hidden="true" className="h-3 w-3" />
                      )}
                      {health.label}
                    </Badge>
                    {provider.feedFreshness && isExternal && (
                      <Badge
                        tone={
                          provider.feedFreshness === 'fresh'
                            ? 'success'
                            : provider.feedFreshness === 'stale'
                              ? 'warning'
                              : 'neutral'
                        }
                      >
                        Freshness: {provider.feedFreshness}
                      </Badge>
                    )}
                  </div>

                  <p className="text-xs text-on-surface-variant">{provider.description}</p>
                  <p className="font-mono text-[11px] text-outline">
                    Privacy: {provider.privacyMode}
                  </p>
                  {provider.usageRestriction && (
                    <p className="font-mono text-[11px] text-outline">
                      Terms: {provider.usageRestriction}
                    </p>
                  )}
                </div>

                <div className="flex flex-col items-end gap-2">
                  {provider.documentationUrl && (
                    <a
                      href={provider.documentationUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 font-mono text-[11px] text-secondary hover:underline"
                    >
                      Official Docs
                      <ExternalLink aria-hidden="true" className="h-3 w-3" />
                    </a>
                  )}
                  {isExternal && (
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={refreshing || !provider.configured}
                        onClick={() => onRefreshProvider(provider.id)}
                        className="rounded-sm border border-outline-variant bg-surface-container-high px-2.5 py-1 text-[11px] font-semibold text-on-surface hover:bg-surface-container-highest disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        Refresh
                      </button>
                      <button
                        type="button"
                        onClick={() => onClearCaches(provider.id)}
                        className="rounded-sm border border-outline-variant bg-surface-container-low px-2.5 py-1 text-[11px] text-on-surface-variant hover:text-on-surface"
                      >
                        Clear
                      </button>
                    </div>
                  )}
                </div>
              </div>

              {isExternal && (
                <dl className="mt-3 grid gap-2 border-t border-outline-variant/80 pt-3 text-[11px] sm:grid-cols-5">
                  <div>
                    <dt className="font-mono text-[10px] uppercase tracking-wider text-outline">
                      Cached Indicators
                    </dt>
                    <dd className="mt-0.5 font-mono font-semibold tabular-nums text-on-surface">
                      {provider.cachedIndicatorCount ?? 0}
                    </dd>
                  </div>
                  <div>
                    <dt className="font-mono text-[10px] uppercase tracking-wider text-outline">
                      Last Successful Update
                    </dt>
                    <dd className="mt-0.5 flex items-center gap-1 font-mono text-on-surface">
                      <Clock aria-hidden="true" className="h-3 w-3 text-outline" />
                      {provider.lastSuccessfulUpdate
                        ? formatTimestamp(provider.lastSuccessfulUpdate)
                        : 'Never'}
                    </dd>
                  </div>
                  <div>
                    <dt className="font-mono text-[10px] uppercase tracking-wider text-outline">
                      Last Attempt
                    </dt>
                    <dd className="mt-0.5 font-mono text-on-surface">
                      {provider.lastAttemptedUpdate
                        ? formatTimestamp(provider.lastAttemptedUpdate)
                        : 'Never'}
                    </dd>
                  </div>
                  <div>
                    <dt className="font-mono text-[10px] uppercase tracking-wider text-outline">
                      Next Scheduled Refresh
                    </dt>
                    <dd className="mt-0.5 font-mono text-on-surface">
                      {provider.nextScheduledRefresh
                        ? formatTimestamp(provider.nextScheduledRefresh)
                        : settings.scheduledRefreshEnabled && settings.externalThreatIntelOptIn
                          ? 'Unavailable'
                          : 'Manual only'}
                      {provider.scheduledCadenceMinutes ? (
                        <span className="block text-[10px] text-outline">
                          Cadence: {formatCadence(provider.scheduledCadenceMinutes)}
                        </span>
                      ) : null}
                    </dd>
                  </div>
                  <div>
                    <dt className="font-mono text-[10px] uppercase tracking-wider text-outline">
                      Last Outcome
                    </dt>
                    <dd
                      className="mt-0.5 truncate text-on-surface-variant"
                      title={provider.lastRefreshOutcome ?? ''}
                    >
                      {provider.lastRefreshOutcome ?? 'No refresh attempted'}
                    </dd>
                  </div>
                </dl>
              )}

              {provider.lastError && (
                <p className="mt-2 rounded-sm border border-error/40 bg-error-container/50 px-2.5 py-1.5 font-mono text-[11px] text-on-error-container">
                  Recent error: {provider.lastError}
                </p>
              )}
            </div>
          );
        })}
      </div>
    </Card>
  );
}

function formatCadence(minutes: number): string {
  if (minutes >= 60 && minutes % 60 === 0) {
    return `${minutes / 60}h`;
  }
  return `${minutes}m`;
}
