import { describe, expect, it } from 'vitest';
import { ScanOrchestrator } from '@/background/scanOrchestrator';
import { computeRiskDistribution } from '@/components/RiskDistributionChart';
import type { ExplainableAssessment, RiskVerdict } from '@/shared/types';
import { PhishGuardRepository } from '@/storage/repository';
import { MemoryStorageAdapter } from '@/storage/storageAdapter';

function makeEntry(id: string, verdict: RiskVerdict): ExplainableAssessment {
  return {
    id,
    url: `https://site-${id}.example`,
    origin: `https://site-${id}.example`,
    hostname: `site-${id}.example`,
    protocol: 'https',
    evaluatedAt: Date.now(),
    assessmentState: verdict === 'not_evaluated' ? 'not_evaluated' : 'evaluated',
    verdict,
    score: verdict === 'not_evaluated' ? null : 50,
    confidence: verdict === 'not_evaluated' ? null : 100,
    summary: 'Test record',
    signals: [],
    contributions: [],
    moduleSummaries: [],
    pageSignals: null,
    limitations: [],
  };
}

describe('Phase 2 dashboard distribution and orchestrator telemetry', () => {
  it('computes risk distribution counts accurately from scan history', () => {
    const history: ExplainableAssessment[] = [
      makeEntry('1', 'low'),
      makeEntry('2', 'moderate'),
      makeEntry('3', 'elevated'),
      makeEntry('4', 'high'),
      makeEntry('5', 'not_evaluated'),
      makeEntry('6', 'not_evaluated'),
    ];

    expect(computeRiskDistribution(history)).toEqual({
      safe: 1,
      suspicious: 2,
      malicious: 1,
      notEvaluated: 2,
      total: 6,
    });
  });

  it('populates URL, domain, and threat-intel telemetry and honors privacy/rule settings', async () => {
    const repo = new PhishGuardRepository(new MemoryStorageAdapter());
    await repo.initialize();
    await repo.addDomainRule('blocklist', 'blocked.example');
    await repo.updateSettings({ anonymizeLocalHistoryUrl: true, localRulesEnabled: true });

    const orchestrator = new ScanOrchestrator(repo);
    const blockedAssessment = await orchestrator.scanUrl({
      rawUrl: 'https://login.blocked.example/auth/step2?foo=bar',
      tabId: 10,
    });

    expect(blockedAssessment.url).toBe('https://login.blocked.example');
    expect(blockedAssessment.verdict).toBe('high');
    expect(blockedAssessment.score).toBe(90);
    expect(blockedAssessment.confidence).toBe(100);
    expect(blockedAssessment.urlMetadata?.pathDepth).toBe(2);
    expect(blockedAssessment.domainMetadata?.tld).toBe('example');
    expect(blockedAssessment.threatIntelResults).toHaveLength(3);

    await repo.updateSettings({ localRulesEnabled: false });
    const unscoredAssessment = await orchestrator.scanUrl({
      rawUrl: 'https://login.blocked.example/auth/step2',
      tabId: 11,
    });
    expect(unscoredAssessment.verdict).toBe('not_evaluated');
    expect(unscoredAssessment.score).toBeNull();
    expect(unscoredAssessment.confidence).toBeNull();
  });
});
