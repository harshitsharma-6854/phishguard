import type {
  DetectionSignal,
  DomainTelemetrySnapshot,
  ModuleExecutionSummary,
  PageSignals,
  RiskVerdict,
  ThreatProviderOutcome,
  TransportProtocol,
  UrlTelemetrySnapshot,
} from '@/shared/types';

export interface TrustContext {
  userAllowlisted?: boolean;
  officialBrand?: string | null;
}

export interface ScoringInput {
  id: string;
  url: string;
  origin: string;
  hostname: string;
  protocol: TransportProtocol;
  tabId?: number;
  evaluatedAt: number;
  signals: DetectionSignal[];
  moduleSummaries: ModuleExecutionSummary[];
  pageSignals: PageSignals | null;
  urlMetadata?: UrlTelemetrySnapshot;
  domainMetadata?: DomainTelemetrySnapshot;
  threatIntelResults?: ThreatProviderOutcome[];
  trustContext?: TrustContext;
  limitations: string[];
}

export interface VerdictThresholds {
  moderateMin: number;
  elevatedMin: number;
  highMin: number;
}

export type CategoryWeights = Record<DetectionSignal['category'], number>;

export interface ScoringConfig {
  thresholds: VerdictThresholds;
  categoryWeights: CategoryWeights;
  corroborationBonusPerModule: number;
  maxCorroborationBonus: number;
}

export const DEFAULT_VERDICT_THRESHOLDS: VerdictThresholds = {
  moderateMin: 25,
  elevatedMin: 50,
  highMin: 75,
};

/**
 * Configurable per-category multipliers applied during risk aggregation.
 * All defaults are 1.0 so per-signal weights remain transparent and predictable.
 */
export const DEFAULT_CATEGORY_WEIGHTS: CategoryWeights = {
  url: 1,
  domain: 1,
  brand: 1,
  'threat-intel': 1,
  'dom-structure': 1,
};

export const DEFAULT_SCORING_CONFIG: ScoringConfig = {
  thresholds: DEFAULT_VERDICT_THRESHOLDS,
  categoryWeights: DEFAULT_CATEGORY_WEIGHTS,
  corroborationBonusPerModule: 0,
  maxCorroborationBonus: 0,
};

export function mapScoreToVerdict(
  score: number,
  thresholds: VerdictThresholds = DEFAULT_VERDICT_THRESHOLDS,
): Exclude<RiskVerdict, 'not_evaluated'> {
  if (score >= thresholds.highMin) {
    return 'high';
  }
  if (score >= thresholds.elevatedMin) {
    return 'elevated';
  }
  if (score >= thresholds.moderateMin) {
    return 'moderate';
  }
  return 'low';
}
