import type { ExplainableAssessment, ExtensionSettings } from '@/shared/types';

export interface NotificationServiceOptions {
  cooldownMs?: number;
  nowFn?: () => number;
  createNotification?: (
    notificationId: string,
    options: chrome.notifications.NotificationOptions<true>,
  ) => Promise<string> | void;
}

const DEFAULT_COOLDOWN_MS = 5 * 60 * 1000;

/**
 * Manages deduplicated browser notifications for high-risk detections.
 * Respects user notification preferences and prevents repeat alert spam.
 */
export class NotificationService {
  private readonly sentKeys = new Map<string, number>();
  private readonly cooldownMs: number;
  private readonly nowFn: () => number;
  private readonly createNotificationFn?: NotificationServiceOptions['createNotification'];

  constructor(options: NotificationServiceOptions = {}) {
    this.cooldownMs = options.cooldownMs ?? DEFAULT_COOLDOWN_MS;
    this.nowFn = options.nowFn ?? (() => Date.now());
    this.createNotificationFn = options.createNotification;
  }

  clearTab(tabId: number): void {
    const prefix = `${tabId}:`;
    for (const key of this.sentKeys.keys()) {
      if (key.startsWith(prefix)) {
        this.sentKeys.delete(key);
      }
    }
  }

  async notifyIfEligible(
    assessment: ExplainableAssessment,
    settings: ExtensionSettings,
  ): Promise<boolean> {
    if (!settings.highRiskAlertsEnabled) {
      return false;
    }

    if (assessment.verdict !== 'high') {
      return false;
    }

    const dedupeKey = `${assessment.tabId ?? 'na'}:${assessment.origin}:${assessment.verdict}`;
    const now = this.nowFn();
    const lastSentAt = this.sentKeys.get(dedupeKey);

    if (lastSentAt !== undefined && now - lastSentAt < this.cooldownMs) {
      return false;
    }

    const notificationId = `phishguard-${assessment.tabId ?? 'tab'}-${now}`;
    const primaryReason =
      assessment.contributions[0]?.title ?? assessment.summary;

    const notificationOptions: chrome.notifications.NotificationOptions<true> = {
      type: 'basic',
      iconUrl:
        typeof chrome !== 'undefined' && chrome.runtime?.getURL
          ? chrome.runtime.getURL('icons/icon-128.png')
          : 'icons/icon-128.png',
      title: `PhishGuard Alert: ${assessment.hostname || assessment.origin}`,
      message: `${primaryReason}${assessment.score !== null ? ` (Risk ${assessment.score}/100)` : ''}`,
      priority: 2,
    };

    try {
      if (this.createNotificationFn) {
        await this.createNotificationFn(notificationId, notificationOptions);
      } else if (
        typeof chrome !== 'undefined' &&
        chrome.notifications?.create
      ) {
        await new Promise<void>((resolve) => {
          chrome.notifications.create(notificationId, notificationOptions, () => {
            resolve();
          });
        });
      } else {
        return false;
      }

      this.sentKeys.set(dedupeKey, now);
      return true;
    } catch {
      return false;
    }
  }
}
