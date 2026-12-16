import { isInspectableUrl } from '@/shared/urlUtils';
import type { NavigationEventHandler, NavigationEventRecord } from './types';

/**
 * Monitors top-level browser navigations using chrome.webNavigation,
 * including committed transition qualifiers and SPA history updates.
 * Filters out subframes (frameId !== 0) and non-HTTP(S) internal schemes.
 */
export class NavigationMonitor {
  private readonly lastSeenByTab = new Map<number, { url: string; phase: string }>();
  private attached = false;

  private readonly handleBeforeNavigate = (
    details: chrome.webNavigation.WebNavigationParentedCallbackDetails,
  ): void => {
    void this.processEvent({
      tabId: details.tabId,
      url: details.url,
      phase: 'before_navigate',
      timestamp: details.timeStamp || Date.now(),
      frameId: details.frameId,
    });
  };

  private readonly handleCommitted = (
    details: chrome.webNavigation.WebNavigationTransitionCallbackDetails,
  ): void => {
    void this.processEvent({
      tabId: details.tabId,
      url: details.url,
      phase: 'committed',
      timestamp: details.timeStamp || Date.now(),
      frameId: details.frameId,
      transitionType: details.transitionType,
      transitionQualifiers: details.transitionQualifiers,
    });
  };

  private readonly handleCompleted = (
    details: chrome.webNavigation.WebNavigationFramedCallbackDetails,
  ): void => {
    void this.processEvent({
      tabId: details.tabId,
      url: details.url,
      phase: 'completed',
      timestamp: details.timeStamp || Date.now(),
      frameId: details.frameId,
    });
  };

  private readonly handleHistoryStateUpdated = (
    details: chrome.webNavigation.WebNavigationTransitionCallbackDetails,
  ): void => {
    void this.processEvent({
      tabId: details.tabId,
      url: details.url,
      phase: 'history_state_updated',
      timestamp: details.timeStamp || Date.now(),
      frameId: details.frameId,
      transitionType: details.transitionType,
      transitionQualifiers: details.transitionQualifiers,
    });
  };

  constructor(private readonly onNavigation: NavigationEventHandler) {}

  attach(): void {
    if (this.attached || typeof chrome === 'undefined' || !chrome.webNavigation) {
      return;
    }
    chrome.webNavigation.onBeforeNavigate.addListener(this.handleBeforeNavigate);
    chrome.webNavigation.onCommitted.addListener(this.handleCommitted);
    chrome.webNavigation.onCompleted.addListener(this.handleCompleted);
    chrome.webNavigation.onHistoryStateUpdated?.addListener(
      this.handleHistoryStateUpdated,
    );
    this.attached = true;
  }

  detach(): void {
    if (!this.attached || typeof chrome === 'undefined' || !chrome.webNavigation) {
      return;
    }
    chrome.webNavigation.onBeforeNavigate.removeListener(this.handleBeforeNavigate);
    chrome.webNavigation.onCommitted.removeListener(this.handleCommitted);
    chrome.webNavigation.onCompleted.removeListener(this.handleCompleted);
    chrome.webNavigation.onHistoryStateUpdated?.removeListener(
      this.handleHistoryStateUpdated,
    );
    this.attached = false;
  }

  clearTab(tabId: number): void {
    this.lastSeenByTab.delete(tabId);
  }

  async processEvent(event: NavigationEventRecord): Promise<boolean> {
    if (event.tabId < 0 || event.frameId !== 0) {
      return false;
    }
    if (!isInspectableUrl(event.url)) {
      return false;
    }

    const previous = this.lastSeenByTab.get(event.tabId);
    if (previous && previous.url === event.url && previous.phase === event.phase) {
      return false;
    }

    this.lastSeenByTab.set(event.tabId, {
      url: event.url,
      phase: event.phase,
    });

    await this.onNavigation(event);
    return true;
  }
}
