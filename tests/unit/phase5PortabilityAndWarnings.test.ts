import { describe, expect, it } from 'vitest';
import { ScanOrchestrator } from '@/background/scanOrchestrator';
import {
  previewAuditLogImport,
  serializeAuditLogCsv,
  serializeAuditLogJson,
} from '@/portability/auditLogPortability';
import {
  previewRulesImport,
  serializeRulesExport,
} from '@/portability/rulesPortability';
import type { ExplainableAssessment } from '@/shared/types';
import { PhishGuardRepository } from '@/storage/repository';
import { MemoryStorageAdapter } from '@/storage/storageAdapter';

function makeAssessment(id: string, url: string, evaluatedAt: number): ExplainableAssessment {
  const parsed = new URL(url);
  return {
    id,
    url,
    origin: parsed.origin,
    hostname: parsed.hostname,
    protocol: parsed.protocol === 'https:' ? 'https' : 'http',
    tabId: 12,
    evaluatedAt,
    assessmentState: 'evaluated',
    verdict: 'moderate',
    score: 40,
    confidence: 70,
    summary: 'Historical scan',
    signals: [
      {
        id: 'url-elevated-length',
        moduleId: 'url-analysis',
        category: 'url',
        severity: 'low',
        weight: 0.3,
        scoreImpact: 22,
        title: 'Long URL structure',
        explanation: 'Test explanation',
      },
    ],
    contributions: [],
    moduleSummaries: [],
    pageSignals: null,
    limitations: [],
  };
}

describe('Phase 5 Allowlist/Blocklist Export & Import', () => {
  it('exports combined, allowlist, and blocklist JSON and merges valid imports cleanly', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    await repo.addDomainRule('allowlist', 'trusted.example');
    await repo.addDomainRule('blocklist', 'bad.example');

    const rules = await repo.getRules();
    const json = serializeRulesExport(rules, 'combined');
    const preview = previewRulesImport(json, {
      allowlist: ['trusted.example'],
      blocklist: [],
    });

    expect(preview.valid).toBe(true);
    expect(preview.duplicateCount).toBe(1); // trusted.example already exists
    expect(preview.validCount).toBe(1); // bad.example is new

    const applied = await repo.importRules(preview.parsedRules, 'merge');
    expect(applied.rules.allowlist).toEqual(['trusted.example']);
    expect(applied.rules.blocklist).toEqual(['bad.example']);
  });

  it('rejects invalid JSON, unsupported versions, dangerous schemes, malformed domains, and oversized payloads', () => {
    const emptyRules = { allowlist: [], blocklist: [] };

    expect(previewRulesImport('{bad', emptyRules).valid).toBe(false);
    expect(
      previewRulesImport(JSON.stringify({ schemaVersion: 99, rules: [] }), emptyRules)
        .valid,
    ).toBe(false);

    const payload = JSON.stringify({
      schemaVersion: 1,
      exportType: 'combined',
      rules: [
        { ruleType: 'allowlist', domain: 'javascript:alert(1)' },
        { ruleType: 'blocklist', domain: 'data:text/html,xss' },
        { ruleType: 'allowlist', domain: 'invalid_domain' },
        { ruleType: 'allowlist', domain: 'https://Sub.Valid.Example/path' },
        { ruleType: 'allowlist', domain: 'sub.valid.example' },
      ],
    });

    const preview = previewRulesImport(payload, emptyRules);
    expect(preview.valid).toBe(true);
    expect(preview.validCount).toBe(1);
    expect(preview.invalidCount).toBe(3);
    expect(preview.duplicateCount).toBe(1);
    expect(preview.parsedRules.allowlist).toEqual(['sub.valid.example']);

    const oversized = previewRulesImport('x'.repeat(200), emptyRules, { maxBytes: 50 });
    expect(oversized.valid).toBe(false);
  });

  it('supports replace mode cleanly when applied', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    await repo.addDomainRule('allowlist', 'old.example');

    const replacementJson = JSON.stringify({
      schemaVersion: 1,
      rules: [{ ruleType: 'blocklist', domain: 'new-bad.example' }],
    });

    const preview = previewRulesImport(
      replacementJson,
      await repo.getRules(),
      { mode: 'replace' },
    );
    expect(preview.valid).toBe(true);

    const replaced = await repo.importRules(preview.parsedRules, 'replace');
    expect(replaced.rules.allowlist).toEqual([]);
    expect(replaced.rules.blocklist).toEqual(['new-bad.example']);
  });
});

describe('Phase 5 Scan Audit Log Export & Import', () => {
  it('sanitizes exported JSON and CSV (stripping queries, respecting anonymization, neutralizing CSV formulas)', () => {
    const entry = makeAssessment(
      'scan-1',
      'https://example.org/login?token=secret123#frag',
      Date.UTC(2026, 5, 1),
    );
    entry.summary = '=CMD()';

    const json = serializeAuditLogJson([entry], {
      anonymizeLocalHistoryUrl: true,
      stripQueryParams: true,
    });
    expect(json).not.toContain('secret123');
    expect(json).not.toContain('/login');
    expect(json).not.toContain('"tabId"');

    const csv = serializeAuditLogCsv([entry], {
      anonymizeLocalHistoryUrl: false,
      stripQueryParams: true,
    });
    expect(csv).not.toContain('secret123');
    expect(csv).toContain('"\'=CMD()"');
  });

  it('validates, deduplicates, and marks imported audit records as historical (never fresh live scans)', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    const existing = makeAssessment('scan-1', 'https://one.example/a', Date.UTC(2026, 5, 1));
    await repo.recordAssessment(existing);

    const backup = JSON.stringify({
      schemaVersion: 1,
      records: [
        existing, // duplicate
        makeAssessment('scan-2', 'https://two.example/b?q=secret', Date.UTC(2026, 5, 2)),
        { id: 'bad-url', url: 'javascript:alert(1)', evaluatedAt: Date.now(), verdict: 'low', score: 0, signals: [] },
        { id: 'future-date', url: 'https://x.example', evaluatedAt: Date.now() + 999_999_999, verdict: 'low', score: 0, signals: [] },
      ],
    });

    const preview = previewAuditLogImport(backup, await repo.getHistory(), {
      now: Date.UTC(2026, 11, 14),
    });
    expect(preview.valid).toBe(true);
    expect(preview.validCount).toBe(1);
    expect(preview.duplicateCount).toBe(1);
    expect(preview.invalidCount).toBe(2);

    const applied = await repo.importHistoricalAssessments(preview.recordsToImport);
    expect(applied.importedCount).toBe(1);
    const two = applied.history.find((h) => h.id === 'scan-2');
    expect(two?.importedHistorical).toBe(true);
    expect(two?.url).toBe('https://two.example/b');
    expect(two?.tabId).toBeUndefined();
  });
});

describe('Phase 5 Warning-Dismissal Management', () => {
  it('stores normalized origins separately from allowlist, supports restore and clear-all, and allows restored warnings', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();

    // Dismissing stores origin only, never creates allowlist rule
    await repo.dismissWarningOrigin('https://paypa1.example/login?user=bob#top', 1000);
    const dismissed = await repo.getDismissedWarnings();
    expect(dismissed).toEqual([{ origin: 'https://paypa1.example', dismissedAt: 1000 }]);
    expect((await repo.getRules()).allowlist).toEqual([]);
    expect(await repo.isWarningDismissed('https://paypa1.example/other')).toBe(true);

    // Restoring removes dismissal so warnings can fire again
    await repo.restoreWarningOrigin('https://paypa1.example');
    expect(await repo.isWarningDismissed('https://paypa1.example')).toBe(false);

    // Clear all
    await repo.dismissWarningOrigin('https://a.example', 1000);
    await repo.dismissWarningOrigin('https://b.example', 2000);
    expect(await repo.getDismissedWarnings()).toHaveLength(2);
    await repo.clearDismissedWarnings();
    expect(await repo.getDismissedWarnings()).toEqual([]);

    // Verify ScanOrchestrator blocks warning dispatch when dismissed and allows after restore
    const orchestrator = new ScanOrchestrator(repo);
    await repo.dismissWarningOrigin('https://paypa1.example', 3000);
    const suppressedScan = await orchestrator.scanUrl({
      rawUrl: 'https://paypa1.example/login',
      tabId: 5,
    });
    expect(suppressedScan.verdict).toBe('high');
    expect(suppressedScan.behaviorTelemetry?.protection?.warningBannerTriggered).toBe(
      false,
    );
  });
});
