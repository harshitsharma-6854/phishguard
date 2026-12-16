import { isExtensionMessage } from '@/shared/messages';
import { isInspectableUrl } from '@/shared/urlUtils';
import { DynamicDomMonitor, extractPageSignals } from './domObserver';
import { PhishGuardWarningBanner } from './warningBanner';

declare global {
  interface Window {
    __PHISHGUARD_CONTENT_INITIALIZED__?: boolean;
  }
}

const SUSPICIOUS_OUTBOUND_HOST_REGEX =
  /^(?:\d{1,3}(?:\.\d{1,3}){3}|0x[0-9a-f]+|\[[0-9a-f:]+\])$/i;
const CREDENTIAL_LINK_KEYWORDS =
  /\b(?:login|signin|sign-in|verify|password|secure|account|banking|wallet|recover)\b/i;

export function shouldPreCheckOutboundUrl(
  rawHref: string,
  currentOrigin: string,
): URL | null {
  let resolved: URL;
  try {
    resolved = new URL(rawHref, currentOrigin);
  } catch {
    return null;
  }
  if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
    return null;
  }
  if (resolved.origin === currentOrigin) {
    return null;
  }

  const host = resolved.hostname.toLowerCase();
  const hasPunycode = host.split('.').some((label) => label.startsWith('xn--'));
  const hasUserinfo = resolved.username !== '' || resolved.password !== '';
  const isIpHost = SUSPICIOUS_OUTBOUND_HOST_REGEX.test(host);
  const isUnusualPort =
    Boolean(resolved.port) && resolved.port !== '80' && resolved.port !== '443';
  const isInsecureCredentialLink =
    resolved.protocol === 'http:' &&
    CREDENTIAL_LINK_KEYWORDS.test(`${host}${resolved.pathname}`);
  const hasDoubleExtension =
    /\.(?:pdf|docx?|xlsx?|png|jpe?g)\.(?:exe|scr|bat|cmd|msi|vbs|js|hta|lnk)$/i.test(
      resolved.pathname,
    );

  if (
    hasPunycode ||
    hasUserinfo ||
    isIpHost ||
    isUnusualPort ||
    isInsecureCredentialLink ||
    hasDoubleExtension
  ) {
    return resolved;
  }
  return null;
}

function initContentScript(): void {
  if (typeof chrome === 'undefined' || !chrome.runtime?.onMessage) {
    return;
  }
  if (window.__PHISHGUARD_CONTENT_INITIALIZED__) {
    return;
  }
  window.__PHISHGUARD_CONTENT_INITIALIZED__ = true;

  if (!isInspectableUrl(window.location.href)) {
    return;
  }

  const warningBanner =
    window.top === window
      ? new PhishGuardWarningBanner(document, {
          onViewDetails: (payload) => {
            void chrome.runtime
              .sendMessage({
                type: 'OPEN_DASHBOARD_FOR_TAB',
                payload: { assessmentId: payload.assessmentId },
              })
              .catch(() => {});
          },
          onDismiss: () => {
            void chrome.runtime
              .sendMessage({
                type: 'DISMISS_WARNING_ORIGIN',
                payload: { origin: window.location.origin },
              })
              .catch(() => {});
          },
        })
      : null;

  let domMonitor: DynamicDomMonitor | null = null;
  let outboundLinkGuardEnabled = true;
  let strictSubmitActive = false;
  const approvedStrictForms = new WeakSet<HTMLFormElement>();
  const approvedOutboundUrls = new Set<string>();

  const updatePolicyFlags = (response: unknown): void => {
    if (!response || typeof response !== 'object') {
      return;
    }
    const r = response as {
      outboundLinkGuardEnabled?: boolean;
      strictSubmitActive?: boolean;
    };
    if (typeof r.outboundLinkGuardEnabled === 'boolean') {
      outboundLinkGuardEnabled = r.outboundLinkGuardEnabled;
    }
    if (typeof r.strictSubmitActive === 'boolean') {
      strictSubmitActive = r.strictSubmitActive;
    }
  };

  chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
    if (
      sender?.id &&
      typeof chrome !== 'undefined' &&
      chrome.runtime?.id &&
      sender.id !== chrome.runtime.id
    ) {
      return false;
    }

    if (!isExtensionMessage(message)) {
      return false;
    }

    if (message.type === 'COLLECT_PAGE_SIGNALS') {
      try {
        const dynamicCounts = domMonitor?.getDynamicCounts();
        const signals = extractPageSignals(
          document,
          window.location.href,
          dynamicCounts,
        );
        sendResponse({ ok: true, signals });
      } catch (error) {
        sendResponse({
          ok: false,
          error: error instanceof Error ? error.message : 'Failed to extract page signals.',
        });
      }
      return false;
    }

    if (message.type === 'SHOW_RISK_WARNING' && warningBanner) {
      if (typeof message.payload.strictSubmitActive === 'boolean') {
        strictSubmitActive = message.payload.strictSubmitActive;
      }
      const displayed = warningBanner.show(
        message.payload,
        window.location.origin,
      );
      sendResponse({ ok: true, displayed });
      return false;
    }

    if (message.type === 'RESTORE_WARNING_ORIGIN' && warningBanner) {
      if (message.payload.origin === window.location.origin) {
        warningBanner.clearDismissedOrigin(window.location.origin);
      }
      sendResponse({ ok: true, dismissedWarnings: [] });
      return false;
    }

    if (message.type === 'CLEAR_DISMISSED_WARNINGS' && warningBanner) {
      warningBanner.clearDismissedOrigin();
      sendResponse({ ok: true, dismissedWarnings: [] });
      return false;
    }

    return false;
  });

  if (window.top === window && warningBanner) {
    const handleOutboundClick = (event: MouseEvent): void => {
      if (
        !outboundLinkGuardEnabled ||
        event.defaultPrevented ||
        event.button !== 0 ||
        event.metaKey ||
        event.ctrlKey ||
        event.shiftKey ||
        event.altKey
      ) {
        return;
      }
      const target = event.target as Element | null;
      const anchor = target?.closest?.('a[href]') as HTMLAnchorElement | null;
      if (!anchor) {
        return;
      }
      const rawHref = anchor.getAttribute('href')?.trim();
      if (!rawHref) {
        return;
      }
      const candidate = shouldPreCheckOutboundUrl(rawHref, window.location.origin);
      if (!candidate || approvedOutboundUrls.has(candidate.toString())) {
        return;
      }

      event.preventDefault();
      event.stopPropagation();

      void chrome.runtime
        .sendMessage({
          type: 'CHECK_OUTBOUND_LINK',
          payload: { url: candidate.toString(), currentOrigin: window.location.origin },
        })
        .then((res: unknown) => {
          const check = res as {
            ok?: boolean;
            enabled?: boolean;
            shouldWarn?: boolean;
            reason?: string;
            score?: number | null;
          };
          if (!check?.ok || check.enabled === false || !check.shouldWarn) {
            approvedOutboundUrls.add(candidate.toString());
            if (anchor.target === '_blank') {
              window.open(candidate.toString(), '_blank', 'noopener,noreferrer');
            } else {
              window.location.assign(candidate.toString());
            }
            return;
          }

          warningBanner.showConfirmationPrompt({
            badgeText:
              check.score !== null && check.score !== undefined
                ? `Outbound Link Guard · ${check.score}/100`
                : 'Outbound Link Guard',
            titleText: `Suspicious destination link to ${candidate.hostname}`,
            reasonText:
              check.reason ??
              'This destination exhibits phishing or insecure credential transport indicators.',
            cancelLabel: 'Stay Safely',
            proceedLabel: 'Proceed Anyway',
            onCancel: () => {},
            onProceed: () => {
              approvedOutboundUrls.add(candidate.toString());
              if (anchor.target === '_blank') {
                window.open(candidate.toString(), '_blank', 'noopener,noreferrer');
              } else {
                window.location.assign(candidate.toString());
              }
            },
          });
        })
        .catch(() => {
          approvedOutboundUrls.add(candidate.toString());
          window.location.assign(candidate.toString());
        });
    };

    const handleStrictFormSubmit = (event: SubmitEvent): void => {
      if (!strictSubmitActive) {
        return;
      }
      const form = event.target as HTMLFormElement | null;
      if (!form || approvedStrictForms.has(form)) {
        return;
      }
      if (!form.querySelector('input[type="password"]')) {
        return;
      }

      event.preventDefault();
      event.stopPropagation();

      warningBanner.showConfirmationPrompt({
        badgeText: 'Strict Protection Mode',
        titleText: `Confirm credential submission on ${window.location.hostname}`,
        reasonText:
          'PhishGuard flagged this site as High Risk. Submitting a password here may expose your credentials.',
        cancelLabel: 'Cancel Submit',
        proceedLabel: 'Submit Anyway',
        onCancel: () => {},
        onProceed: () => {
          approvedStrictForms.add(form);
          form.submit();
        },
      });
    };

    document.addEventListener('click', handleOutboundClick, true);
    document.addEventListener('submit', handleStrictFormSubmit, true);

    domMonitor = new DynamicDomMonitor({
      doc: document,
      getUrl: () => window.location.href,
      onSignalsChanged: (signals) => {
        if (!isInspectableUrl(window.location.href)) {
          return;
        }
        void chrome.runtime
          .sendMessage({
            type: 'CONTENT_DOM_MUTATION',
            payload: { signals },
          })
          .then(updatePolicyFlags)
          .catch(() => {});
      },
    });
    domMonitor.start();

    const cleanup = (): void => {
      domMonitor?.stop();
      document.removeEventListener('click', handleOutboundClick, true);
      document.removeEventListener('submit', handleStrictFormSubmit, true);
    };
    window.addEventListener('pagehide', cleanup, { once: true });
    window.addEventListener('beforeunload', cleanup, { once: true });

    try {
      const signals = extractPageSignals(document, window.location.href);
      void chrome.runtime
        .sendMessage({
          type: 'CONTENT_PAGE_READY',
          payload: { signals },
        })
        .then(updatePolicyFlags)
        .catch(() => {
          // Service worker may be sleeping or not ready; popup scan can still query signals.
        });
    } catch {
      // Ignore transient DOM access errors during teardown
    }
  }
}

initContentScript();
