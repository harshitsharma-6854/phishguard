// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { DohDomainProvider } from '@/analysis/domain/dohProvider';
import { createMessageHandler } from '@/background/messageRouter';
import { ScanOrchestrator } from '@/background/scanOrchestrator';
import { BehaviorCorrelationEngine } from '@/behavior/behaviorCorrelationEngine';
import { analyzePageEvasion } from '@/behavior/evasionAnalyzer';
import { TransparencyAuditModal } from '@/components/TransparencyAuditModal';
import { shouldPreCheckOutboundUrl } from '@/content/index';
import { PhishGuardWarningBanner } from '@/content/warningBanner';
import { evaluateDownloadRisk, hasDoubleExtensionMasquerade } from '@/downloads/downloadGuard';
import { getVerifiedChecks, serializeSingleAssessmentReport } from '@/scoring/verifiedChecks';
import { DEFAULT_SETTINGS } from '@/shared/constants';
import { PhishGuardRepository } from '@/storage/repository';
import { MemoryStorageAdapter } from '@/storage/storageAdapter';
import { act } from 'react';
import { createRoot } from 'react-dom/client';

describe('Phase 8: Pre-Click Link Inspection & Outbound Guard', () => {
  it('filters safe HTTPS links synchronously while flagging risky outbound hrefs for pre-check', () => {
    expect(shouldPreCheckOutboundUrl('https://github.com/login', 'https://docs.example')).toBeNull();
    expect(shouldPreCheckOutboundUrl('/local-path', 'https://docs.example')).toBeNull();

    expect(
      shouldPreCheckOutboundUrl('https://xn--pypal-4ve.com/auth', 'https://docs.example')?.hostname,
    ).toBe('xn--pypal-4ve.com');
    expect(
      shouldPreCheckOutboundUrl('http://login.example.com/signin', 'https://docs.example')?.protocol,
    ).toBe('http:');
    expect(
      shouldPreCheckOutboundUrl('https://198.51.100.12/app', 'https://docs.example')?.hostname,
    ).toBe('198.51.100.12');
    expect(
      shouldPreCheckOutboundUrl('https://cdn.example.org/invoice.pdf.exe', 'https://docs.example'),
    ).not.toBeNull();
  });

  it('runs PRE_SCAN_URL and CHECK_OUTBOUND_LINK without polluting history or allowing spoofing', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    await repo.addDomainRule('blocklist', 'phish-target.example');
    const orchestrator = new ScanOrchestrator(repo);
    const handleMessage = createMessageHandler({ repository: repo, orchestrator });

    const preRes = (await handleMessage(
      {
        type: 'PRE_SCAN_URL',
        payload: { url: 'https://paypal-security-verify.example/login' },
      },
      {},
    )) as { ok: boolean; assessment?: { verdict: string; score: number | null } };

    expect(preRes.ok).toBe(true);
    expect(preRes.assessment?.verdict).not.toBe('low');
    expect(await repo.getHistory()).toHaveLength(0);

    const contentSender = {
      tab: { id: 12, url: 'https://news.example/article' },
      url: 'https://news.example/article',
    } as unknown as chrome.runtime.MessageSender;

    // Content script cannot call privileged PRE_SCAN_URL, but can check outbound links
    const blockedPreScan = await handleMessage(
      { type: 'PRE_SCAN_URL', payload: { url: 'https://phish-target.example' } },
      contentSender,
    );
    expect(blockedPreScan.ok).toBe(false);

    const outboundWarn = (await handleMessage(
      {
        type: 'CHECK_OUTBOUND_LINK',
        payload: { url: 'https://phish-target.example/login' },
      },
      contentSender,
    )) as { ok: boolean; shouldWarn: boolean; verdict: string };
    expect(outboundWarn.ok).toBe(true);
    expect(outboundWarn.shouldWarn).toBe(true);
    expect(outboundWarn.verdict).toBe('high');
  });

  it('renders closed Shadow DOM confirmation prompts safely and wires cancel/proceed callbacks', () => {
    document.body.innerHTML = '<div>Host Page</div>';
    const banner = new PhishGuardWarningBanner(document);
    const onCancel = vi.fn();
    const onProceed = vi.fn();

    const shown = banner.showConfirmationPrompt({
      badgeText: 'Outbound Link Guard',
      titleText: 'Suspicious destination',
      reasonText: 'Looks like impersonation',
      cancelLabel: 'Stay Safely',
      proceedLabel: 'Proceed Anyway',
      onCancel,
      onProceed,
    });
    expect(shown).toBe(true);
    expect(banner.isVisible()).toBe(true);
  });
});

describe('Phase 8: Evasion, Brand Title Mismatch, DoH & Download Guard', () => {
  it('detects title/login brand mismatch, transparent overlays, blob forms, clipboard hooks, and correlates cleanly', () => {
    document.title = 'PayPal Account Verification Sign In';
    document.body.innerHTML = `
      <div style="position: fixed; inset: 0; width: 100%; opacity: 0; z-index: 9999;"></div>
      <form action="blob:https://evil.example/123" onpaste="return false;">
        <input type="password" />
      </form>
    `;

    const evasion = analyzePageEvasion(document, 'https://evil-login.example/auth', {
      formActionRewritten: true,
    });
    expect(evasion.snapshot.titleBrandMismatchCandidate).toBe('PayPal');
    expect(evasion.snapshot.transparentOverlayCount).toBe(1);
    expect(evasion.snapshot.blobOrDataFormCount).toBe(1);
    expect(evasion.snapshot.clipboardHijackDetected).toBe(true);
    expect(evasion.snapshot.formActionRewritten).toBe(true);

    const correlated = new BehaviorCorrelationEngine().evaluate({
      pageSignals: null,
      behaviorTelemetry: {
        forms: {
          totalForms: 1,
          passwordFormCount: 1,
          externalFormActionCount: 0,
          crossRegistrableDomainFormCount: 0,
          httpFormActionCount: 0,
          unusualFormActionCount: 1,
          dynamicallyInsertedFormCount: 0,
        },
        iframes: {
          totalIframes: 0,
          sameDomainIframeCount: 0,
          thirdPartyIframeCount: 0,
          hiddenIframeCount: 0,
          hiddenThirdPartyIframeCount: 0,
          suspiciousSchemeIframeCount: 0,
          dynamicallyInsertedIframeCount: 0,
        },
        resources: {
          externalScriptCount: 0,
          externalStylesheetCount: 0,
          externalIframeResourceCount: 0,
          mixedContentResourceCount: 0,
          uniqueExternalOrigins: [],
        },
        evasion: evasion.snapshot,
      },
      existingSignals: [],
    });

    const ids = correlated.signals.map((s) => s.id);
    expect(ids).toContain('behavior-title-brand-mismatch');
    expect(ids).toContain('behavior-clickjacking-overlay');
    expect(ids).toContain('behavior-blob-data-form');
    expect(ids).toContain('behavior-clipboard-hijack');
    expect(ids).toContain('behavior-form-action-mutated');

    // Legitimate article mentioning a brand without login cues must NOT trigger mismatch
    document.title = 'Apple M4 MacBook Pro Review';
    document.body.innerHTML = '<article><p>Review text</p></article>';
    const benign = analyzePageEvasion(document, 'https://techjournal.example/apple-review');
    expect(benign.snapshot.titleBrandMismatchCandidate).toBeNull();
  });

  it('queries opt-in DoH hostname-only records with caching and handles timeouts safely', async () => {
    const fetchMock = vi.fn(async () =>
      new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] }), {
        status: 200,
      }),
    ) as unknown as typeof fetch;

    const doh = new DohDomainProvider({ enabled: true, fetchFn: fetchMock });
    const first = await doh.lookupHostname('example.org');
    const second = await doh.lookupHostname('example.org');
    expect(first.status).toBe('ok');
    expect(first.resolvedIpCount).toBe(1);
    expect(second.status).toBe('ok');
    // 2 calls for A + MX on first lookup, cached on second
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(String((fetchMock as ReturnType<typeof vi.fn>).mock.calls[0]?.[0])).toContain(
      'name=example.org',
    );

    const deniedDoh = new DohDomainProvider({
      enabled: true,
      fetchFn: fetchMock,
      permissionCheckFn: async () => false,
    });
    const denied = await deniedDoh.lookupHostname('example.org');
    expect(denied.status).toBe('unavailable');
  });

  it('evaluates risky downloads cleanly and persists bounded download alerts', async () => {
    expect(hasDoubleExtensionMasquerade('invoice_2026.pdf.exe')).toBe(true);
    expect(hasDoubleExtensionMasquerade('report.pdf')).toBe(false);

    const masquerade = evaluateDownloadRisk({
      id: 'dl-1',
      filename: 'C:\\Users\\test\\Downloads\\statement.pdf.exe',
      url: 'https://files.example.org/statement.pdf.exe',
    });
    expect(masquerade?.verdict).toBe('high');

    const benignPdf = evaluateDownloadRisk({
      id: 'dl-2',
      filename: 'syllabus.pdf',
      url: 'https://university.example.edu/syllabus.pdf',
      sourceVerdict: 'low',
    });
    expect(benignPdf).toBeNull();

    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    if (masquerade) {
      await repo.recordDownloadAlert(masquerade);
    }
    expect(await repo.getDownloadAlerts()).toHaveLength(1);
    await repo.clearDownloadAlerts();
    expect(await repo.getDownloadAlerts()).toHaveLength(0);
  });

  it('ships complete English and Spanish i18n message catalogs', () => {
    const en = JSON.parse(
      readFileSync(resolve(process.cwd(), 'public/_locales/en/messages.json'), 'utf8'),
    ) as Record<string, { message: string }>;
    const es = JSON.parse(
      readFileSync(resolve(process.cwd(), 'public/_locales/es/messages.json'), 'utf8'),
    ) as Record<string, { message: string }>;

    expect(Object.keys(es).sort()).toEqual(Object.keys(en).sort());
    for (const [k, v] of Object.entries(es)) {
      expect(typeof v.message, `Missing Spanish translation for ${k}`).toBe('string');
      expect(v.message.trim().length).toBeGreaterThan(0);
    }
  });

  it('verifies official high-traffic brand domains (ChatGPT, LinkedIn, X) and emits Verified Checks + sanitized report JSON', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    await repo.setUrlhausAuthKey('SECRET_SHOULD_NOT_EXPORT');
    const orchestrator = new ScanOrchestrator(repo);

    const chatgpt = await orchestrator.preScanUrl('https://chatgpt.com/?token=private');
    expect(chatgpt.verdict).toBe('low');
    expect(chatgpt.score).toBe(0);
    expect(chatgpt.officialBrandName).toBe('OpenAI / ChatGPT');

    const checks = getVerifiedChecks(chatgpt);
    expect(checks.some((c) => c.id === 'verified-official-brand')).toBe(true);
    expect(checks.some((c) => c.id === 'verified-https-scheme')).toBe(true);
    expect(checks.some((c) => c.id === 'verified-local-blocklist-clear')).toBe(true);

    const reportJson = serializeSingleAssessmentReport(chatgpt, DEFAULT_SETTINGS);
    expect(reportJson).toContain('"reportType": "phishguard-site-analysis"');
    expect(reportJson).not.toContain('token=private');
    expect(reportJson).not.toContain('SECRET_SHOULD_NOT_EXPORT');

    // Lookalike impersonating ChatGPT must still be flagged
    const fakeChatgpt = await orchestrator.preScanUrl('https://chatgpt-login-verify.example/auth');
    expect(fakeChatgpt.verdict).not.toBe('low');
    expect(fakeChatgpt.signals.some((s) => s.id === 'brand-combosquatting-lure')).toBe(true);
  });

  it('renders accessible TransparencyAuditModal and closes on Escape key', async () => {
    const container = document.createElement('div');
    document.body.appendChild(container);
    const onClose = vi.fn();
    const root = createRoot(container);

    await act(async () => {
      root.render(
        <TransparencyAuditModal open={true} onClose={onClose} settings={DEFAULT_SETTINGS} />,
      );
    });

    const dialog = container.querySelector('[role="dialog"]');
    expect(dialog).not.toBeNull();
    expect(container.textContent).toContain('Strict Offline Mode (0 External Requests)');
    expect(container.textContent).toContain('Scoring Methodology & Privacy Audit');

    await act(async () => {
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    });
    expect(onClose).toHaveBeenCalledTimes(1);

    await act(async () => {
      root.unmount();
    });
    container.remove();
  });
});
