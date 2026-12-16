import { describe, expect, it } from 'vitest';
import { DEFAULT_SETTINGS } from '@/shared/constants';
import type { ExplainableAssessment } from '@/shared/types';
import { PhishGuardRepository } from '@/storage/repository';
import { MemoryStorageAdapter } from '@/storage/storageAdapter';

function makeSampleAssessment(id: string, tabId = 1): ExplainableAssessment {
  return {
    id,
    url: `https://example.com/${id}`,
    origin: 'https://example.com',
    hostname: 'example.com',
    protocol: 'https',
    tabId,
    evaluatedAt: Date.now(),
    assessmentState: 'not_evaluated',
    verdict: 'not_evaluated',
    score: null,
    summary: 'Phase 1 baseline.',
    signals: [],
    contributions: [],
    moduleSummaries: [],
    pageSignals: null,
    limitations: [],
  };
}

describe('PhishGuardRepository', () => {
  it('initializes defaults without overwriting existing user preferences', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();

    const initialSettings = await repo.getSettings();
    expect(initialSettings).toEqual(DEFAULT_SETTINGS);

    await repo.updateSettings({ stripQueryParams: false });
    await repo.initialize();

    const afterReinit = await repo.getSettings();
    expect(afterReinit.stripQueryParams).toBe(false);
  });

  it('clamps history limits and trims stored history when limit shrinks', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();

    for (let i = 0; i < 8; i += 1) {
      await repo.recordAssessment(makeSampleAssessment(`item-${i}`, i));
    }
    expect(await repo.getHistory()).toHaveLength(8);

    const updated = await repo.updateSettings({ maxHistoryEntries: 2 });
    expect(updated.maxHistoryEntries).toBe(5); // clamped minimum
    expect(await repo.getHistory()).toHaveLength(5);
  });

  it('manages allowlist and blocklist mutually exclusively', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();

    await repo.addDomainRule('allowlist', 'https://GitHub.com/login');
    expect((await repo.getRules()).allowlist).toEqual(['github.com']);

    await repo.addDomainRule('blocklist', 'github.com');
    const rules = await repo.getRules();
    expect(rules.allowlist).toEqual([]);
    expect(rules.blocklist).toEqual(['github.com']);

    const bad = await repo.addDomainRule('allowlist', 'not a domain');
    expect(bad.error).toBeDefined();
  });

  it('caches per-tab assessments and clears all data cleanly', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();

    const assessment = makeSampleAssessment('tab-scan', 42);
    await repo.recordAssessment(assessment);
    expect((await repo.getTabAssessment(42))?.id).toBe('tab-scan');

    await repo.clearAllData();
    expect(await repo.getTabAssessment(42)).toBeNull();
    expect(await repo.getHistory()).toEqual([]);
  });

  it('coalesces duplicate scan records for the same tab and URL within a single visit', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();

    const now = Date.now();
    await repo.recordAssessment({
      ...makeSampleAssessment('pre-dom', 9),
      url: 'https://example.com/',
      evaluatedAt: now,
    });
    await repo.recordAssessment({
      ...makeSampleAssessment('with-dom', 9),
      url: 'https://example.com/',
      evaluatedAt: now + 200,
      assessmentState: 'evaluated',
      verdict: 'low',
      score: 0,
      confidence: 65,
      pageSignals: {
        origin: 'https://example.com',
        protocol: 'https',
        collectedAt: now + 200,
        formCount: 1,
        hasPasswordInput: false,
        externalFormActionCount: 0,
        iframeCount: 0,
        hiddenIframeCount: 0,
        externalLinkCount: 0,
        totalLinkCount: 2,
        note: 'Structural only',
      },
    });
    await repo.recordAssessment({
      ...makeSampleAssessment('dom-mutation', 9),
      url: 'https://example.com/',
      evaluatedAt: now + 1500,
      assessmentState: 'evaluated',
      verdict: 'low',
      score: 0,
      confidence: 65,
      pageSignals: {
        origin: 'https://example.com',
        protocol: 'https',
        collectedAt: now + 1500,
        formCount: 1,
        hasPasswordInput: false,
        externalFormActionCount: 0,
        iframeCount: 0,
        hiddenIframeCount: 0,
        externalLinkCount: 0,
        totalLinkCount: 3,
        note: 'Structural only',
      },
    });

    const history = await repo.getHistory();
    expect(history).toHaveLength(1);
    expect(history[0]?.id).toBe('dom-mutation');
    expect(history[0]?.verdict).toBe('low');
  });
});
