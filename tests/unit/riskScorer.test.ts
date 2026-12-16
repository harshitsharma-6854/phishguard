import { describe, expect, it } from 'vitest';
import { ExplainableRiskScorer } from '@/scoring/riskScorer';
import type { DetectionSignal } from '@/shared/types';

describe('ExplainableRiskScorer', () => {
  const baseInput = {
    id: 'test-1',
    url: 'https://example.com',
    origin: 'https://example.com',
    hostname: 'example.com',
    protocol: 'https' as const,
    evaluatedAt: 1_700_000_000_000,
    moduleSummaries: [],
    pageSignals: null,
    limitations: ['Phase 1 foundation'],
  };

  it('returns not_evaluated with null score when no risk-bearing signals exist', () => {
    const scorer = new ExplainableRiskScorer();
    const assessment = scorer.score({
      ...baseInput,
      signals: [],
    });

    expect(assessment.assessmentState).toBe('not_evaluated');
    expect(assessment.verdict).toBe('not_evaluated');
    expect(assessment.score).toBeNull();
    expect(assessment.contributions).toEqual([]);
  });

  it('keeps score null when only informational signals exist', () => {
    const scorer = new ExplainableRiskScorer();
    const infoSignal: DetectionSignal = {
      id: 'info-only',
      moduleId: 'threat-intel',
      category: 'threat-intel',
      severity: 'info',
      weight: 0.2,
      scoreImpact: 0,
      title: 'Allowlisted domain',
      explanation: 'User rule match.',
    };

    const assessment = scorer.score({
      ...baseInput,
      signals: [infoSignal],
    });

    expect(assessment.verdict).toBe('not_evaluated');
    expect(assessment.score).toBeNull();
  });

  it('aggregates weighted signals into sorted explainable contributions', () => {
    const scorer = new ExplainableRiskScorer();
    const signals: DetectionSignal[] = [
      {
        id: 'sig-low',
        moduleId: 'url-analysis',
        category: 'url',
        severity: 'low',
        weight: 0.5,
        scoreImpact: 30,
        title: 'Low impact factor',
        explanation: 'Synthetic test signal A.',
      },
      {
        id: 'sig-high',
        moduleId: 'threat-intel',
        category: 'threat-intel',
        severity: 'high',
        weight: 1,
        scoreImpact: 90,
        title: 'High impact factor',
        explanation: 'Synthetic test signal B.',
      },
    ];

    const assessment = scorer.score({
      ...baseInput,
      signals,
    });

    expect(assessment.assessmentState).toBe('evaluated');
    expect(assessment.score).toBe(70); // (30*0.5 + 90*1) / 1.5 = 70
    expect(assessment.verdict).toBe('elevated');
    expect(assessment.contributions.map((c) => c.signalId)).toEqual([
      'sig-high',
      'sig-low',
    ]);
  });

  it('evaluates full local inspection (URL+Domain+Brand+Threat+DOM) with 0 risk signals as Low risk (0/100)', () => {
    const scorer = new ExplainableRiskScorer();
    const assessment = scorer.score({
      ...baseInput,
      moduleSummaries: [
        { moduleId: 'url-analysis', displayName: 'URL', lifecycle: 'ready', executedAt: 1, durationMs: 0, summary: 'ok' },
        { moduleId: 'domain-intelligence', displayName: 'Domain', lifecycle: 'ready', executedAt: 1, durationMs: 0, summary: 'ok' },
        { moduleId: 'brand-impersonation', displayName: 'Brand', lifecycle: 'ready', executedAt: 1, durationMs: 0, summary: 'ok' },
        { moduleId: 'threat-intel', displayName: 'Threat Intel', lifecycle: 'ready', executedAt: 1, durationMs: 0, summary: 'ok' },
        { moduleId: 'page-signals', displayName: 'Page', lifecycle: 'ready', executedAt: 1, durationMs: 0, summary: 'ok' },
      ],
      pageSignals: {
        origin: 'https://example.com',
        protocol: 'https',
        collectedAt: 1,
        formCount: 1,
        hasPasswordInput: false,
        externalFormActionCount: 0,
        iframeCount: 0,
        hiddenIframeCount: 0,
        externalLinkCount: 2,
        totalLinkCount: 5,
        note: 'Structural only',
      },
      signals: [],
    });

    expect(assessment.assessmentState).toBe('evaluated');
    expect(assessment.verdict).toBe('low');
    expect(assessment.score).toBe(0);
    expect(assessment.confidence).toBe(70);
  });

  it('evaluates URL+Domain+Brand+LocalRules checks without DOM telemetry as Low risk (0/100, 55% confidence)', () => {
    const scorer = new ExplainableRiskScorer();
    const assessment = scorer.score({
      ...baseInput,
      moduleSummaries: [
        { moduleId: 'url-analysis', displayName: 'URL', lifecycle: 'ready', executedAt: 1, durationMs: 0, summary: 'ok' },
        { moduleId: 'domain-intelligence', displayName: 'Domain', lifecycle: 'ready', executedAt: 1, durationMs: 0, summary: 'ok' },
        { moduleId: 'brand-impersonation', displayName: 'Brand', lifecycle: 'ready', executedAt: 1, durationMs: 0, summary: 'ok' },
        { moduleId: 'threat-intel', displayName: 'Threat Intel', lifecycle: 'ready', executedAt: 1, durationMs: 0, summary: 'ok' },
      ],
      pageSignals: null,
      signals: [],
    });

    expect(assessment.assessmentState).toBe('evaluated');
    expect(assessment.verdict).toBe('low');
    expect(assessment.score).toBe(0);
    expect(assessment.confidence).toBe(55);
  });

  it('suppresses benign search-query and hidden-iframe noise on verified official brand domains while keeping real threats', () => {
    const scorer = new ExplainableRiskScorer();
    const benignSearch = scorer.score({
      ...baseInput,
      url: 'https://www.google.com/search',
      hostname: 'www.google.com',
      trustContext: { userAllowlisted: false, officialBrand: 'Google' },
      signals: [
        {
          id: 'url-excessive-length',
          moduleId: 'url-analysis',
          category: 'url',
          severity: 'medium',
          weight: 0.55,
          scoreImpact: 45,
          title: 'Unusually long URL',
          explanation: 'Long search query',
        },
        {
          id: 'url-high-entropy',
          moduleId: 'url-analysis',
          category: 'url',
          severity: 'low',
          weight: 0.4,
          scoreImpact: 30,
          title: 'High-entropy URL path or query',
          explanation: 'Search query tokens',
        },
      ],
    });

    expect(benignSearch.verdict).toBe('low');
    expect(benignSearch.score).toBe(0);
    expect(benignSearch.confidence).toBe(85);

    const realThreatOnOfficial = scorer.score({
      ...baseInput,
      hostname: 'www.google.com',
      trustContext: { userAllowlisted: false, officialBrand: 'Google' },
      signals: [
        {
          id: 'behavior-password-external-form',
          moduleId: 'page-signals',
          category: 'dom-structure',
          severity: 'high',
          weight: 0.95,
          scoreImpact: 80,
          title: 'Password form submits to external domain',
          explanation: 'Critical threat remains active',
        },
      ],
    });
    expect(realThreatOnOfficial.verdict).toBe('high');
    expect(realThreatOnOfficial.score).toBe(76);
  });
});
