import { t } from '@/shared/i18n';
import type { WarningBannerPayload } from '@/shared/messages';

export interface WarningBannerCallbacks {
  onViewDetails?: (payload: WarningBannerPayload) => void;
  onDismiss?: (payload: WarningBannerPayload) => void;
}

const BANNER_STYLES = `
  :host {
    all: initial;
    position: fixed;
    top: 12px;
    left: 50%;
    transform: translateX(-50%);
    z-index: 2147483647;
    width: min(760px, calc(100vw - 24px));
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  .pg-banner {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 12px 16px;
    border-radius: 4px;
    background: #090A0C;
    color: #E2E2E9;
    border: 1px solid #FF5451;
    border-left: 4px solid #FF5451;
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.72);
  }
  .pg-info {
    flex: 1 1 320px;
    min-width: 0;
  }
  .pg-header {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
    font-weight: 600;
    color: #E2E2E9;
  }
  .pg-badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 2px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 10px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    background: rgba(104, 0, 10, 0.75);
    color: #FF5451;
    border: 1px solid rgba(255, 84, 81, 0.5);
  }
  .pg-reason {
    margin: 4px 0 0;
    font-size: 12px;
    line-height: 1.45;
    color: #AAABB1;
    word-break: break-word;
  }
  .pg-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }
  .pg-btn {
    cursor: pointer;
    border-radius: 4px;
    font-size: 12px;
    font-weight: 600;
    padding: 7px 12px;
    border: 1px solid transparent;
    transition: background-color 0.12s ease;
  }
  .pg-btn:focus-visible {
    outline: 2px solid #26C289;
    outline-offset: 2px;
  }
  .pg-privacy {
    margin: 4px 0 0;
    font-size: 11px;
    color: #75777D;
  }
  @media (prefers-reduced-motion: reduce) {
    .pg-btn {
      transition: none;
    }
  }
  .pg-btn-primary {
    background: #FF5451;
    color: #410004;
  }
  .pg-btn-primary:hover {
    background: #FFDAD7;
  }
  .pg-btn-secondary {
    background: #14161A;
    color: #E2E2E9;
    border-color: #2E3036;
  }
  .pg-btn-secondary:hover {
    background: #22252B;
  }
`;

/**
 * Isolated closed Shadow DOM warning banner.
 * Uses textContent exclusively to prevent DOM-based XSS and avoids tampering
 * with any webpage inputs, forms, or navigation.
 */
export class PhishGuardWarningBanner {
  private host: HTMLElement | null = null;
  private shadowRoot: ShadowRoot | null = null;
  private currentPayload: WarningBannerPayload | null = null;
  private readonly dismissedOrigins = new Set<string>();

  constructor(
    private readonly doc: Document,
    private readonly callbacks: WarningBannerCallbacks = {},
  ) {}

  isVisible(): boolean {
    return this.host !== null && this.host.isConnected;
  }

  isDismissedForOrigin(origin: string): boolean {
    return this.dismissedOrigins.has(origin);
  }

  clearDismissedOrigin(origin?: string): void {
    if (origin) {
      this.dismissedOrigins.delete(origin);
    } else {
      this.dismissedOrigins.clear();
    }
  }

  show(payload: WarningBannerPayload, origin: string): boolean {
    if (this.dismissedOrigins.has(origin)) {
      return false;
    }

    const parent = this.doc.documentElement ?? this.doc.body;
    if (!parent) {
      return false;
    }

    if (!this.host || !this.shadowRoot) {
      const host = this.doc.createElement('div');
      host.setAttribute('data-phishguard-host', 'true');
      host.setAttribute('role', 'region');
      host.setAttribute('aria-label', 'PhishGuard Security Warning');
      const shadow = host.attachShadow({ mode: 'closed' });
      this.host = host;
      this.shadowRoot = shadow;
    }

    this.currentPayload = payload;
    this.renderIntoShadow(this.shadowRoot, payload, origin);

    if (!this.host.isConnected) {
      parent.appendChild(this.host);
    }
    return true;
  }

  dismiss(origin?: string): void {
    if (origin) {
      this.dismissedOrigins.add(origin);
    }
    if (this.host && this.host.isConnected) {
      this.host.remove();
    }
    if (this.currentPayload) {
      this.callbacks.onDismiss?.(this.currentPayload);
    }
  }

  private renderIntoShadow(
    shadow: ShadowRoot,
    payload: WarningBannerPayload,
    origin: string,
  ): void {
    while (shadow.firstChild) {
      shadow.removeChild(shadow.firstChild);
    }

    const style = this.doc.createElement('style');
    style.textContent = BANNER_STYLES;
    shadow.appendChild(style);

    const container = this.doc.createElement('div');
    container.className = 'pg-banner';
    container.setAttribute('role', 'alert');

    const info = this.doc.createElement('div');
    info.className = 'pg-info';

    const header = this.doc.createElement('div');
    header.className = 'pg-header';

    const badge = this.doc.createElement('span');
    badge.className = 'pg-badge';
    const headlinePrefix =
      payload.verdict === 'high'
        ? t('bannerHeadlineHigh')
        : t('bannerHeadlineSuspicious');
    badge.textContent =
      payload.score !== null
        ? `${headlinePrefix} · ${payload.score}/100`
        : headlinePrefix;

    const title = this.doc.createElement('span');
    title.textContent = `Suspicious activity detected on ${sanitizeText(payload.hostname)}`;

    header.appendChild(badge);
    header.appendChild(title);

    const reason = this.doc.createElement('p');
    reason.className = 'pg-reason';
    reason.textContent = sanitizeText(payload.reason);

    const privacy = this.doc.createElement('p');
    privacy.className = 'pg-privacy';
    privacy.textContent = t('bannerPrivacyNote');

    info.appendChild(header);
    info.appendChild(reason);
    info.appendChild(privacy);

    const actions = this.doc.createElement('div');
    actions.className = 'pg-actions';

    const viewBtn = this.doc.createElement('button');
    viewBtn.type = 'button';
    viewBtn.className = 'pg-btn pg-btn-primary';
    viewBtn.textContent = t('bannerViewDetails');
    viewBtn.addEventListener('click', () => {
      this.callbacks.onViewDetails?.(payload);
    });

    const dismissBtn = this.doc.createElement('button');
    dismissBtn.type = 'button';
    dismissBtn.className = 'pg-btn pg-btn-secondary';
    dismissBtn.textContent = t('bannerDismiss');
    dismissBtn.addEventListener('click', () => {
      this.dismiss(origin);
    });

    actions.appendChild(viewBtn);
    actions.appendChild(dismissBtn);

    container.appendChild(info);
    container.appendChild(actions);
    shadow.appendChild(container);
  }

  /**
   * Renders an isolated Shadow DOM confirmation prompt for pre-click outbound link
   * protection or strict high-risk password submit confirmation.
   */
  showConfirmationPrompt(options: {
    badgeText: string;
    titleText: string;
    reasonText: string;
    cancelLabel: string;
    proceedLabel: string;
    onCancel: () => void;
    onProceed: () => void;
  }): boolean {
    const parent = this.doc.documentElement ?? this.doc.body;
    if (!parent) {
      return false;
    }

    if (!this.host || !this.shadowRoot) {
      const host = this.doc.createElement('div');
      host.setAttribute('data-phishguard-host', 'true');
      host.setAttribute('role', 'region');
      host.setAttribute('aria-label', 'PhishGuard Security Prompt');
      const shadow = host.attachShadow({ mode: 'closed' });
      this.host = host;
      this.shadowRoot = shadow;
    }

    const shadow = this.shadowRoot;
    while (shadow.firstChild) {
      shadow.removeChild(shadow.firstChild);
    }

    const style = this.doc.createElement('style');
    style.textContent = BANNER_STYLES;
    shadow.appendChild(style);

    const container = this.doc.createElement('div');
    container.className = 'pg-banner';
    container.setAttribute('role', 'alertdialog');

    const info = this.doc.createElement('div');
    info.className = 'pg-info';

    const header = this.doc.createElement('div');
    header.className = 'pg-header';

    const badge = this.doc.createElement('span');
    badge.className = 'pg-badge';
    badge.textContent = sanitizeText(options.badgeText);

    const title = this.doc.createElement('span');
    title.textContent = sanitizeText(options.titleText);

    header.appendChild(badge);
    header.appendChild(title);

    const reason = this.doc.createElement('p');
    reason.className = 'pg-reason';
    reason.textContent = sanitizeText(options.reasonText);

    const privacy = this.doc.createElement('p');
    privacy.className = 'pg-privacy';
    privacy.textContent = t('bannerPrivacyNote');

    info.appendChild(header);
    info.appendChild(reason);
    info.appendChild(privacy);

    const actions = this.doc.createElement('div');
    actions.className = 'pg-actions';

    const cancelBtn = this.doc.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'pg-btn pg-btn-primary';
    cancelBtn.textContent = sanitizeText(options.cancelLabel);
    cancelBtn.addEventListener('click', () => {
      if (this.host && this.host.isConnected) {
        this.host.remove();
      }
      options.onCancel();
    });

    const proceedBtn = this.doc.createElement('button');
    proceedBtn.type = 'button';
    proceedBtn.className = 'pg-btn pg-btn-secondary';
    proceedBtn.textContent = sanitizeText(options.proceedLabel);
    proceedBtn.addEventListener('click', () => {
      if (this.host && this.host.isConnected) {
        this.host.remove();
      }
      options.onProceed();
    });

    actions.appendChild(cancelBtn);
    actions.appendChild(proceedBtn);

    container.appendChild(info);
    container.appendChild(actions);
    shadow.appendChild(container);

    if (!this.host.isConnected) {
      parent.appendChild(this.host);
    }
    return true;
  }
}

function sanitizeText(value: string): string {
  return value.replace(/[\u0000-\u001F\u007F]/g, ' ').trim().slice(0, 320);
}
