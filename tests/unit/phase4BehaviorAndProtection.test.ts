import { afterEach, describe, expect, it, vi } from 'vitest';
import { NotificationService } from '@/background/notificationService';
import { ScanOrchestrator } from '@/background/scanOrchestrator';
import { BehaviorCorrelationEngine } from '@/behavior/behaviorCorrelationEngine';
import { analyzeFormSecurity } from '@/behavior/formAnalyzer';
import { analyzeIframeSecurity } from '@/behavior/iframeAnalyzer';
import { analyzeExternalResources } from '@/behavior/resourceAnalyzer';
import { DynamicDomMonitor } from '@/content/domObserver';
import { PhishGuardWarningBanner } from '@/content/warningBanner';
import { NavigationBehaviorAnalyzer } from '@/navigation/navigationBehaviorAnalyzer';
import { ExplainableRiskScorer } from '@/scoring/riskScorer';
import type { ExplainableAssessment } from '@/shared/types';
import { PhishGuardRepository } from '@/storage/repository';
import { MemoryStorageAdapter } from '@/storage/storageAdapter';

afterEach(() => {
  document.body.innerHTML = '';
  document.documentElement.querySelectorAll('[data-phishguard-host]').forEach((el) => el.remove());
  vi.useRealTimers();
});

describe('Phase 4 Form Security Analyzer', () => {
  it('allows same-domain and subdomain form actions without false positives', () => {
    document.body.innerHTML = `
      <form action="/login" method="post">
        <input type="password" name="pw" value="secret-do-not-read" />
      </form>
      <form action="https://auth.example.com/session" method="post">
        <input type="password" name="pw2" value="another-secret" />
      </form>
    `;

    const result = analyzeFormSecurity(document, 'https://app.example.com/signin');
    expect(result.snapshot.totalForms).toBe(2);
    expect(result.snapshot.passwordFormCount).toBe(2);
    expect(result.snapshot.crossRegistrableDomainFormCount).toBe(0);
    expect(result.signals).toEqual([]);
  });

  it('detects cross-domain form actions, external password destinations, and HTTP form submissions', () => {
    document.body.innerHTML = `
      <form action="https://unrelated-collector.example/steal" method="post">
        <input type="password" name="pw" value="never-read-this" />
      </form>
      <form action="http://insecure.example.org/submit" method="post">
        <input type="text" name="email" />
      </form>
    `;

    const result = analyzeFormSecurity(document, 'https://portal.example.com/login');
    const ids = result.signals.map((s) => s.id);
    expect(result.snapshot.crossRegistrableDomainFormCount).toBe(2);
    expect(result.snapshot.httpFormActionCount).toBe(1);
    expect(ids).toContain('behavior-password-external-form');
    expect(ids).toContain('behavior-http-form');
    expect(JSON.stringify(result)).not.toContain('never-read-this');
  });

  it('flags password forms submitting over unencrypted HTTP', () => {
    document.body.innerHTML = `
      <form action="http://login.example.org/auth" method="post">
        <input type="password" name="pw" />
      </form>
    `;

    const result = analyzeFormSecurity(document, 'http://login.example.org/');
    expect(result.signals.some((s) => s.id === 'behavior-password-http-form')).toBe(true);
  });
});

describe('Phase 4 Iframe & External Resource Analyzers', () => {
  it('allows same-domain and visible third-party iframes while flagging hidden external iframes', () => {
    document.body.innerHTML = `
      <iframe src="/widget.html" width="300" height="200"></iframe>
      <iframe src="https://cdn.example.net/embed" width="560" height="315"></iframe>
      <iframe src="https://hidden-tracker.example/frame" width="0" height="0"></iframe>
    `;

    const result = analyzeIframeSecurity(document, 'https://example.com/');
    expect(result.snapshot.totalIframes).toBe(3);
    expect(result.snapshot.sameDomainIframeCount).toBe(1);
    expect(result.snapshot.thirdPartyIframeCount).toBe(2);
    expect(result.snapshot.hiddenThirdPartyIframeCount).toBe(1);
    expect(result.signals.map((s) => s.id)).toEqual([
      'behavior-hidden-external-iframe',
    ]);
  });

  it('analyzes external scripts and stylesheets without query tokens and flags mixed active content', () => {
    document.head.innerHTML = `
      <script src="https://cdn.example.net/lib.js?token=secret123"></script>
      <link rel="stylesheet" href="https://styles.example.org/app.css?v=2" />
      <script src="http://insecure.example.org/payload.js"></script>
    `;

    const result = analyzeExternalResources(document, 'https://example.com/');
    expect(result.snapshot.externalScriptCount).toBe(2);
    expect(result.snapshot.externalStylesheetCount).toBe(1);
    expect(result.snapshot.mixedContentResourceCount).toBe(1);
    expect(result.snapshot.uniqueExternalOrigins).toEqual([
      'http://insecure.example.org',
      'https://cdn.example.net',
      'https://styles.example.org',
    ]);
    expect(JSON.stringify(result)).not.toContain('secret123');
    expect(result.signals.some((s) => s.id === 'behavior-mixed-active-content')).toBe(true);
  });
});

describe('Phase 4 Dynamic DOM Monitoring (MutationObserver)', () => {
  it('detects dynamically added forms and iframes, debounces rapid mutations, and cleans up cleanly', async () => {
    vi.useFakeTimers();
    const onSignalsChanged = vi.fn();

    const monitor = new DynamicDomMonitor({
      doc: document,
      getUrl: () => 'https://example.com/app',
      onSignalsChanged,
      debounceMs: 250,
      minIntervalMs: 500,
    });

    monitor.start();

    // Insert a form and an iframe rapidly
    const form = document.createElement('form');
    form.setAttribute('action', 'https://collector.example/post');
    const pw = document.createElement('input');
    pw.type = 'password';
    form.appendChild(pw);
    document.body.appendChild(form);

    const iframe = document.createElement('iframe');
    iframe.setAttribute('src', 'https://hidden.example/f');
    iframe.setAttribute('width', '0');
    iframe.setAttribute('height', '0');
    document.body.appendChild(iframe);

    // Flush microtasks so MutationObserver delivers batched records
    await Promise.resolve();
    expect(onSignalsChanged).not.toHaveBeenCalled();

    vi.advanceTimersByTime(300);
    expect(onSignalsChanged).toHaveBeenCalledTimes(1);

    const emitted = onSignalsChanged.mock.calls[0]?.[0];
    expect(emitted.behavior?.forms.dynamicallyInsertedFormCount).toBe(1);
    expect(emitted.behavior?.iframes.dynamicallyInsertedIframeCount).toBe(1);
    expect(emitted.behavior?.iframes.hiddenThirdPartyIframeCount).toBe(1);

    // Stop monitor and ensure further mutations do not emit
    monitor.stop();
    const form2 = document.createElement('form');
    document.body.appendChild(form2);
    await Promise.resolve();
    vi.advanceTimersByTime(2000);
    expect(onSignalsChanged).toHaveBeenCalledTimes(1);
  });
});

describe('Phase 4 Navigation Behavior Analyzer', () => {
  it('handles normal SPA navigation cleanly while flagging rapid redirect bursts', () => {
    const nav = new NavigationBehaviorAnalyzer(10_000);

    // Normal SPA transitions on same domain
    nav.recordEvent({
      tabId: 1,
      url: 'https://app.example.com/home',
      phase: 'completed',
      timestamp: 1000,
      frameId: 0,
    });
    nav.recordEvent({
      tabId: 1,
      url: 'https://app.example.com/settings',
      phase: 'history_state_updated',
      timestamp: 1500,
      frameId: 0,
    });

    const spaResult = nav.evaluateTab(1);
    expect(spaResult.snapshot.spaNavigationCount).toBe(1);
    expect(spaResult.snapshot.rapidNavigationDetected).toBe(false);
    expect(spaResult.signals).toEqual([]);

    // Rapid redirect chain on tab 2
    nav.recordEvent({
      tabId: 2,
      url: 'https://hop1.example/a',
      phase: 'committed',
      timestamp: 2000,
      frameId: 0,
      transitionQualifiers: ['server_redirect'],
    });
    nav.recordEvent({
      tabId: 2,
      url: 'https://hop2.example/b',
      phase: 'committed',
      timestamp: 2500,
      frameId: 0,
      transitionQualifiers: ['client_redirect'],
    });
    nav.recordEvent({
      tabId: 2,
      url: 'https://hop3.example/c',
      phase: 'committed',
      timestamp: 3000,
      frameId: 0,
      transitionQualifiers: ['server_redirect'],
    });

    const redirectResult = nav.evaluateTab(2);
    expect(redirectResult.snapshot.observedRedirectCount).toBe(3);
    expect(redirectResult.snapshot.rapidNavigationDetected).toBe(true);
    expect(redirectResult.signals.some((s) => s.id === 'nav-rapid-redirect-chain')).toBe(
      true,
    );
  });
});

describe('Phase 4 Behavior Correlation & Duplicate Prevention', () => {
  it('correlates password external form + brand suspicion without duplicate risk counting', () => {
    const engine = new BehaviorCorrelationEngine();
    const scorer = new ExplainableRiskScorer();

    const existingSignals = [
      {
        id: 'brand-lookalike-domain',
        moduleId: 'brand-impersonation' as const,
        category: 'brand' as const,
        severity: 'medium' as const,
        confidence: 72,
        dedupeKey: 'brand-impersonation:paypal',
        weight: 0.75,
        scoreImpact: 56,
        title: 'Lookalike domain resembling PayPal',
        explanation: 'Lookalike domain.',
      },
    ];

    const correlation = engine.evaluate({
      pageSignals: null,
      behaviorTelemetry: {
        forms: {
          totalForms: 1,
          passwordFormCount: 1,
          externalFormActionCount: 1,
          crossRegistrableDomainFormCount: 1,
          httpFormActionCount: 0,
          unusualFormActionCount: 0,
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
          externalScriptCount: 2,
          externalStylesheetCount: 1,
          externalIframeResourceCount: 0,
          mixedContentResourceCount: 0,
          uniqueExternalOrigins: ['https://cdn.example.net'],
        },
      },
      existingSignals,
    });

    expect(correlation.snapshot.correlatedFindingCount).toBe(1);
    const allSignals = [...existingSignals, ...correlation.signals];
    const assessment = scorer.score({
      id: 'corr-1',
      url: 'https://paypa1.example/login',
      origin: 'https://paypa1.example',
      hostname: 'paypa1.example',
      protocol: 'https',
      evaluatedAt: Date.now(),
      signals: allSignals,
      moduleSummaries: [],
      pageSignals: null,
      limitations: [],
    });

    // Both behavior-password-external-form and behavior-correlated-credential-harvest share dedupeKey
    const passwordRiskContributions = assessment.contributions.filter(
      (c) =>
        c.signalId === 'behavior-password-external-form' ||
        c.signalId === 'behavior-correlated-credential-harvest',
    );
    expect(passwordRiskContributions).toHaveLength(1);
    expect(passwordRiskContributions[0]?.signalId).toBe(
      'behavior-correlated-credential-harvest',
    );
    expect(assessment.verdict).toBe('high');
  });

  it('keeps standalone hidden third-party iframes low-risk unless paired with credential/brand suspicion', () => {
    const engine = new BehaviorCorrelationEngine();
    const scorer = new ExplainableRiskScorer();

    const standalone = engine.evaluate({
      pageSignals: null,
      behaviorTelemetry: {
        forms: {
          totalForms: 0,
          passwordFormCount: 0,
          externalFormActionCount: 0,
          crossRegistrableDomainFormCount: 0,
          httpFormActionCount: 0,
          unusualFormActionCount: 0,
          dynamicallyInsertedFormCount: 0,
        },
        iframes: {
          totalIframes: 1,
          sameDomainIframeCount: 0,
          thirdPartyIframeCount: 1,
          hiddenIframeCount: 1,
          hiddenThirdPartyIframeCount: 1,
          suspiciousSchemeIframeCount: 0,
          dynamicallyInsertedIframeCount: 1,
        },
        resources: {
          externalScriptCount: 2,
          externalStylesheetCount: 0,
          externalIframeResourceCount: 1,
          mixedContentResourceCount: 0,
          uniqueExternalOrigins: ['https://challenges.example'],
        },
      },
      existingSignals: [],
    });

    const assessment = scorer.score({
      id: 'standalone-iframe',
      url: 'https://webapp.example/',
      origin: 'https://webapp.example',
      hostname: 'webapp.example',
      protocol: 'https',
      evaluatedAt: Date.now(),
      signals: standalone.signals,
      moduleSummaries: [],
      pageSignals: null,
      limitations: [],
    });

    expect(assessment.verdict).toBe('low');
    expect(assessment.score).toBe(6);
  });
});

describe('Phase 4 Active Protection (Warning Banner & Notification Deduplication)', () => {
  it('deduplicates repeated notifications within cooldown and respects disabled preferences', async () => {
    let now = 100_000;
    const createMock = vi.fn();
    const service = new NotificationService({
      cooldownMs: 60_000,
      nowFn: () => now,
      createNotification: createMock,
    });

    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    const settings = await repo.getSettings();

    const highRiskAssessment: ExplainableAssessment = {
      id: 'warn-1',
      url: 'https://evil.example/login',
      origin: 'https://evil.example',
      hostname: 'evil.example',
      protocol: 'https',
      tabId: 5,
      evaluatedAt: now,
      assessmentState: 'evaluated',
      verdict: 'high',
      score: 88,
      confidence: 92,
      summary: 'High risk detected',
      signals: [],
      contributions: [
        {
          signalId: 'sig-1',
          moduleId: 'brand-impersonation',
          title: 'Brand impersonation',
          weight: 1,
          rawImpact: 88,
          weightedContribution: 88,
          explanation: 'Impersonates brand',
        },
      ],
      moduleSummaries: [],
      pageSignals: null,
      limitations: [],
    };

    expect(await service.notifyIfEligible(highRiskAssessment, settings)).toBe(true);
    expect(await service.notifyIfEligible(highRiskAssessment, settings)).toBe(false);
    expect(createMock).toHaveBeenCalledTimes(1);

    now += 61_000;
    expect(await service.notifyIfEligible(highRiskAssessment, settings)).toBe(true);
    expect(createMock).toHaveBeenCalledTimes(2);

    const disabledSettings = { ...settings, highRiskAlertsEnabled: false };
    now += 61_000;
    expect(await service.notifyIfEligible(highRiskAssessment, disabledSettings)).toBe(
      false,
    );
  });

  it('renders isolated Shadow DOM warning safely without script execution and supports dismiss', () => {
    const onViewDetails = vi.fn();
    const banner = new PhishGuardWarningBanner(document, { onViewDetails });

    const payload = {
      assessmentId: 'a-1',
      hostname: '<img src=x onerror=alert(1)>',
      verdict: 'high' as const,
      score: 90,
      reason: '<script>window.__xss=1</script>External credential submission',
    };

    const shown = banner.show(payload, 'https://evil.example');
    expect(shown).toBe(true);
    expect(banner.isVisible()).toBe(true);

    const host = document.documentElement.querySelector('[data-phishguard-host="true"]');
    expect(host).not.toBeNull();
    // Closed shadow root prevents webpage JS from accessing host.shadowRoot
    expect((host as HTMLElement).shadowRoot).toBeNull();
    expect((window as unknown as { __xss?: number }).__xss).toBeUndefined();

    // Dismissing suppresses repeat display for same origin
    banner.dismiss('https://evil.example');
    expect(banner.isVisible()).toBe(false);
    expect(banner.show(payload, 'https://evil.example')).toBe(false);
  });

  it('integrates behavior correlation into ScanOrchestrator cleanly', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    const orchestrator = new ScanOrchestrator(repo);

    const assessment = await orchestrator.scanUrl({
      rawUrl: 'https://paypa1-verify.example/login',
      tabId: 12,
      pageSignals: {
        origin: 'https://paypa1-verify.example',
        protocol: 'https',
        collectedAt: Date.now(),
        formCount: 1,
        hasPasswordInput: true,
        externalFormActionCount: 1,
        iframeCount: 0,
        hiddenIframeCount: 0,
        externalLinkCount: 0,
        totalLinkCount: 1,
        behavior: {
          forms: {
            totalForms: 1,
            passwordFormCount: 1,
            externalFormActionCount: 1,
            crossRegistrableDomainFormCount: 1,
            httpFormActionCount: 0,
            unusualFormActionCount: 0,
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
        },
        note: 'Test',
      },
    });

    expect(assessment.behaviorTelemetry?.correlation?.evaluated).toBe(true);
    expect(assessment.behaviorTelemetry?.correlation?.correlatedFindingCount).toBe(1);
    expect(assessment.verdict).toBe('high');
  });
});
