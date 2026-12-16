import type { ThreatProviderStatus } from '@/shared/types';
import type { PhishGuardRepository } from '@/storage/repository';
import type { ThreatIntelRegistry } from './registry';

export const REFRESH_ALARM_PREFIX = 'phishguard:refresh:';

/**
 * Provider-specific minimum polling cadences in minutes, aligned with
 * documented community terms and fair-use guidance.
 */
export const PROVIDER_REFRESH_CADENCE_MINUTES: Record<string, number> = {
  'openphish-community': 720, // 12 hours per OpenPhish Community Feed update cadence
  'urlhaus-abusech': 15, // 15 minutes (safely above abuse.ch 5-minute minimum polling guidance)
};

export interface ChromeAlarmLike {
  name: string;
  scheduledTime: number;
  periodInMinutes?: number;
}

export interface AlarmsApiAdapter {
  create(
    name: string,
    alarmInfo: { delayInMinutes?: number; periodInMinutes?: number },
  ): Promise<void> | void;
  clear(name: string): Promise<boolean> | boolean;
  getAll(): Promise<ChromeAlarmLike[]>;
}

export function createChromeAlarmsAdapter(): AlarmsApiAdapter | null {
  if (typeof chrome === 'undefined' || !chrome.alarms) {
    return null;
  }
  return {
    create: (name, alarmInfo) => chrome.alarms.create(name, alarmInfo),
    clear: (name) => chrome.alarms.clear(name),
    getAll: () => chrome.alarms.getAll(),
  };
}

export function getAlarmNameForProvider(providerId: string): string {
  return `${REFRESH_ALARM_PREFIX}${providerId}`;
}

export function getProviderIdFromAlarmName(alarmName: string): string | null {
  if (!alarmName.startsWith(REFRESH_ALARM_PREFIX)) {
    return null;
  }
  const providerId = alarmName.slice(REFRESH_ALARM_PREFIX.length).trim();
  return providerId || null;
}

export interface ScheduledRefreshManagerOptions {
  repository: PhishGuardRepository;
  registry: ThreatIntelRegistry;
  alarms?: AlarmsApiAdapter | null;
  nowFn?: () => number;
}

/**
 * Coordinates MV3 `chrome.alarms`-based background threat feed refreshes without
 * relying on `setInterval` or persistent background pages. Safe across service
 * worker restarts and enforces per-provider concurrency & cadence locks.
 */
export class ScheduledRefreshManager {
  private readonly alarms: AlarmsApiAdapter | null;
  private readonly nowFn: () => number;
  private readonly inFlightProviders = new Map<string, Promise<ThreatProviderStatus[]>>();
  private syncQueue: Promise<void> = Promise.resolve();

  constructor(private readonly options: ScheduledRefreshManagerOptions) {
    this.alarms =
      options.alarms !== undefined ? options.alarms : createChromeAlarmsAdapter();
    this.nowFn = options.nowFn ?? (() => Date.now());
  }

  /**
   * Synchronizes MV3 alarms with persisted settings, opt-in flags, and provider
   * readiness. Safe to invoke on `onInstalled`, `onStartup`, and settings updates
   * without generating duplicate alarms.
   */
  async syncAlarms(): Promise<void> {
    this.syncQueue = this.syncQueue.then(() => this.performSyncAlarms()).catch(() => {});
    return this.syncQueue;
  }

  private async performSyncAlarms(): Promise<void> {
    if (!this.alarms) {
      return;
    }

    const [settings, authKey, existingAlarms, statuses] = await Promise.all([
      this.options.repository.getSettings(),
      this.options.repository.getUrlhausAuthKey(),
      this.alarms.getAll(),
      this.options.registry.getStatuses(),
    ]);

    const existingByName = new Map<string, ChromeAlarmLike>();
    for (const alarm of existingAlarms) {
      if (alarm.name.startsWith(REFRESH_ALARM_PREFIX)) {
        existingByName.set(alarm.name, alarm);
      }
    }

    const desiredProviders = new Set<string>();
    if (settings.externalThreatIntelOptIn && settings.scheduledRefreshEnabled) {
      if (settings.enabledThreatProviders.openphish) {
        desiredProviders.add('openphish-community');
      }
      if (settings.enabledThreatProviders.urlhaus && Boolean(authKey)) {
        desiredProviders.add('urlhaus-abusech');
      }
    }

    // Clear alarms that should no longer be scheduled (including unknown stale alarms)
    for (const alarmName of existingByName.keys()) {
      const providerId = getProviderIdFromAlarmName(alarmName);
      if (!providerId || !desiredProviders.has(providerId)) {
        await this.alarms.clear(alarmName);
      }
    }

    const statusByProvider = new Map(statuses.map((s) => [s.id, s]));
    const now = this.nowFn();

    // Ensure each eligible provider has exactly one properly cadenced alarm
    for (const providerId of desiredProviders) {
      const periodInMinutes = PROVIDER_REFRESH_CADENCE_MINUTES[providerId];
      if (!periodInMinutes) {
        continue;
      }

      const alarmName = getAlarmNameForProvider(providerId);
      const existing = existingByName.get(alarmName);
      if (existing && existing.periodInMinutes === periodInMinutes) {
        continue;
      }

      if (existing) {
        await this.alarms.clear(alarmName);
      }

      const status = statusByProvider.get(providerId);
      const periodMs = periodInMinutes * 60_000;
      const lastAttempt = status?.lastAttemptedUpdate ?? null;

      let delayInMinutes = 1;
      if (lastAttempt !== null && lastAttempt <= now) {
        const elapsedMs = now - lastAttempt;
        if (elapsedMs < periodMs) {
          delayInMinutes = Math.max(1, Math.ceil((periodMs - elapsedMs) / 60_000));
        }
      }

      await this.alarms.create(alarmName, {
        delayInMinutes,
        periodInMinutes,
      });
    }
  }

  /**
   * Executes a single scheduled refresh when triggered by `chrome.alarms.onAlarm`.
   * Ignores unrelated alarms, enforces opt-in/provider toggles, and coalesces
   * overlapping executions for the same provider.
   */
  async handleAlarm(alarmName: string): Promise<boolean> {
    const providerId = getProviderIdFromAlarmName(alarmName);
    if (!providerId) {
      return false;
    }

    const settings = await this.options.repository.getSettings();
    if (!settings.externalThreatIntelOptIn || !settings.scheduledRefreshEnabled) {
      await this.alarms?.clear(alarmName);
      return false;
    }

    const providerEnabled =
      providerId === 'openphish-community'
        ? settings.enabledThreatProviders.openphish
        : providerId === 'urlhaus-abusech'
          ? settings.enabledThreatProviders.urlhaus
          : false;

    if (!providerEnabled) {
      await this.alarms?.clear(alarmName);
      return false;
    }

    if (providerId === 'urlhaus-abusech') {
      const key = await this.options.repository.getUrlhausAuthKey();
      if (!key) {
        await this.alarms?.clear(alarmName);
        return false;
      }
    }

    await this.triggerRefresh(providerId, false);
    return true;
  }

  /**
   * Runs a provider (or all providers) refresh with per-provider concurrency protection.
   * Manual calls (`force = true`) bypass minimum-age gating while preserving in-flight
   * request deduplication.
   */
  async triggerRefresh(
    providerId?: string,
    force = false,
  ): Promise<ThreatProviderStatus[]> {
    const lockKey = providerId ?? '__all__';
    const active = this.inFlightProviders.get(lockKey);
    if (active) {
      return active;
    }

    if (!providerId) {
      const batch = Promise.all(
        Object.keys(PROVIDER_REFRESH_CADENCE_MINUTES).map((id) =>
          this.triggerRefresh(id, force),
        ),
      ).then(() => this.getEnrichedStatuses());
      this.inFlightProviders.set(lockKey, batch);
      try {
        return await batch;
      } finally {
        this.inFlightProviders.delete(lockKey);
      }
    }

    const run = this.options.registry
      .refreshProvider(providerId, force)
      .then(() => this.getEnrichedStatuses());

    this.inFlightProviders.set(lockKey, run);
    try {
      return await run;
    } finally {
      this.inFlightProviders.delete(lockKey);
    }
  }

  /**
   * Augments provider statuses with accurate schedule metadata.
   * Sets `nextScheduledRefresh` to `null` whenever scheduling is disabled or no
   * matching alarm is reliably present.
   */
  async enrichStatuses(
    statuses: ThreatProviderStatus[],
  ): Promise<ThreatProviderStatus[]> {
    const settings = await this.options.repository.getSettings();
    const alarms = this.alarms ? await this.alarms.getAll() : [];
    const alarmsByProvider = new Map<string, ChromeAlarmLike>();

    for (const alarm of alarms) {
      const providerId = getProviderIdFromAlarmName(alarm.name);
      if (providerId) {
        alarmsByProvider.set(providerId, alarm);
      }
    }

    const scheduleActive =
      settings.externalThreatIntelOptIn && settings.scheduledRefreshEnabled;

    return statuses.map((status) => {
      const cadence = PROVIDER_REFRESH_CADENCE_MINUTES[status.id] ?? null;
      const alarm = alarmsByProvider.get(status.id);
      const nextScheduledRefresh =
        scheduleActive &&
        status.configured &&
        alarm &&
        typeof alarm.scheduledTime === 'number' &&
        Number.isFinite(alarm.scheduledTime)
          ? alarm.scheduledTime
          : null;

      return {
        ...status,
        scheduledCadenceMinutes: cadence,
        nextScheduledRefresh,
      };
    });
  }

  async getEnrichedStatuses(): Promise<ThreatProviderStatus[]> {
    const raw = await this.options.registry.getStatuses();
    return this.enrichStatuses(raw);
  }
}
