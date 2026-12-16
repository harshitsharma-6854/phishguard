// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  RiskDistributionChart,
  computeRiskDistribution,
} from '@/components/RiskDistributionChart';
import { RiskGauge } from '@/components/RiskGauge';
import { PhishGuardWarningBanner } from '@/content/warningBanner';
import { DashboardApp } from '@/dashboard/DashboardApp';
import { PopupApp } from '@/popup/PopupApp';
import { DEFAULT_SETTINGS, DEFAULT_USER_RULES, MODULE_CATALOG } from '@/shared/constants';
import { SettingsPanel } from '@/settings/SettingsPanel';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const roots: Root[] = [];

function mountElement(element: React.ReactElement): HTMLDivElement {
  const container = document.createElement('div');
  document.body.appendChild(container);
  const root = createRoot(container);
  roots.push(root);
  act(() => {
    root.render(element);
  });
  return container;
}

afterEach(() => {
  while (roots.length > 0) {
    const r = roots.pop()!;
    act(() => {
      r.unmount();
    });
  }
  document.body.innerHTML = '';
  vi.unstubAllGlobals();
});

describe('Phase 6: Accessibility, Keyboard Navigation & Reduced Motion', () => {
  it('renders semantic landmarks, skip links, ARIA tablist with ArrowRight keyboard navigation in DashboardApp', async () => {
    vi.stubGlobal('chrome', {
      runtime: {
        sendMessage: vi.fn(async (msg: { type: string }) => {
          if (msg.type === 'GET_DASHBOARD_STATE') {
            return {
              ok: true,
              settings: DEFAULT_SETTINGS,
              rules: DEFAULT_USER_RULES,
              history: [],
              modules: MODULE_CATALOG,
              threatProviders: [],
              dismissedWarnings: [],
              customBrands: [],
              urlhausKeyConfigured: false,
            };
          }
          return { ok: true };
        }),
      },
    });

    const container = document.createElement('div');
    document.body.appendChild(container);
    const root = createRoot(container);
    roots.push(root);

    await act(async () => {
      root.render(<DashboardApp />);
      await Promise.resolve();
      await Promise.resolve();
    });

    const skipLink = container.querySelector('a[href="#main-content"]');
    expect(skipLink?.textContent).toContain('Skip to main content');
    expect(container.querySelector('main#main-content')).not.toBeNull();
    expect(container.querySelector('[aria-live="polite"]')).not.toBeNull();

    const tabs = Array.from(container.querySelectorAll('[role="tab"]')) as HTMLButtonElement[];
    expect(tabs.length).toBe(5);
    const firstTab = tabs[0]!;
    const secondTab = tabs[1]!;
    expect(firstTab.getAttribute('aria-selected')).toBe('true');

    // Keyboard ArrowRight switches tab selection cleanly to Scan History
    await act(async () => {
      firstTab.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    });
    expect(secondTab.getAttribute('aria-selected')).toBe('true');
    expect(container.querySelector('[role="tabpanel"]')?.getAttribute('aria-labelledby')).toBe(
      secondTab.id,
    );
  });

  it('provides accessible labels, switch roles, and custom brand form controls in SettingsPanel', () => {
    const container = mountElement(
      <SettingsPanel
        settings={DEFAULT_SETTINGS}
        rules={DEFAULT_USER_RULES}
        customBrands={[]}
        onSettingsChange={() => {}}
        onRulesChange={() => {}}
        onDataCleared={() => {}}
      />,
    );

    expect(container.querySelector('[aria-live="polite"]')).not.toBeNull();
    const scheduledSwitch = container.querySelector('#toggle-scheduled-refresh');
    expect(scheduledSwitch?.getAttribute('role')).toBe('switch');
    expect(scheduledSwitch?.getAttribute('aria-checked')).toBe('false');

    expect(container.querySelector('#custom-brand-name')).not.toBeNull();
    expect(container.querySelector('#custom-brand-domain')).not.toBeNull();
  });

  it('provides accessible popup structure, non-color risk text alternatives, and reduced-motion styles', () => {
    const gauge = mountElement(<RiskGauge score={null} verdict="not_evaluated" />);
    expect(gauge.querySelector('svg[role="img"]')?.getAttribute('aria-label')).toContain(
      'Risk score not evaluated',
    );
    expect(gauge.querySelector('circle')).toBeNull();

    const safeGauge = mountElement(<RiskGauge score={0} verdict="low" confidence={55} />);
    expect(safeGauge.querySelector('svg[role="img"]')?.getAttribute('aria-label')).toContain(
      'Risk score 0 out of 100',
    );
    expect(safeGauge.querySelector('circle')?.getAttribute('fill')).toBe('#26C289');

    const chart = mountElement(
      <RiskDistributionChart counts={computeRiskDistribution([])} />,
    );
    expect(chart.textContent).toContain('Safe');
    expect(chart.textContent).toContain('Suspicious');

    const popup = mountElement(<PopupApp />);
    expect(popup.querySelector('main')).not.toBeNull();
    expect(popup.querySelector('h1')?.textContent).toContain('PhishGuard');

    const css = readFileSync(resolve(process.cwd(), 'src/styles/index.css'), 'utf8');
    expect(css).toContain('@media (prefers-reduced-motion: reduce)');
    expect(css).toContain('focus-visible');

    const bannerSrc = readFileSync(
      resolve(process.cwd(), 'src/content/warningBanner.ts'),
      'utf8',
    );
    expect(bannerSrc).toContain('@media (prefers-reduced-motion: reduce)');
    expect(typeof PhishGuardWarningBanner).toBe('function');
  });
});
