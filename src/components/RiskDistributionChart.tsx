import type { ScanHistoryEntry } from '@/shared/types';

export interface RiskDistributionCounts {
  safe: number;
  suspicious: number;
  malicious: number;
  notEvaluated: number;
  total: number;
}

export function computeRiskDistribution(
  history: ScanHistoryEntry[],
): RiskDistributionCounts {
  let safe = 0;
  let suspicious = 0;
  let malicious = 0;
  let notEvaluated = 0;

  for (const entry of history) {
    switch (entry.verdict) {
      case 'low':
        safe += 1;
        break;
      case 'moderate':
      case 'elevated':
        suspicious += 1;
        break;
      case 'high':
        malicious += 1;
        break;
      case 'not_evaluated':
      default:
        notEvaluated += 1;
        break;
    }
  }

  return {
    safe,
    suspicious,
    malicious,
    notEvaluated,
    total: history.length,
  };
}

interface RiskDistributionChartProps {
  counts: RiskDistributionCounts;
}

export function RiskDistributionChart({ counts }: RiskDistributionChartProps) {
  const segments = [
    {
      key: 'safe',
      label: 'Safe',
      count: counts.safe,
      barClass: 'bg-primary',
      dotClass: 'bg-primary',
    },
    {
      key: 'suspicious',
      label: 'Suspicious',
      count: counts.suspicious,
      barClass: 'bg-warning',
      dotClass: 'bg-warning',
    },
    {
      key: 'malicious',
      label: 'Malicious',
      count: counts.malicious,
      barClass: 'bg-error',
      dotClass: 'bg-error',
    },
    {
      key: 'not_evaluated',
      label: 'Not Evaluated',
      count: counts.notEvaluated,
      barClass: 'bg-outline',
      dotClass: 'bg-outline',
    },
  ];

  return (
    <div className="space-y-3">
      {counts.total === 0 ? (
        <div className="rounded-sm border border-dashed border-outline-variant bg-surface-container-lowest px-3 py-4 text-center text-xs text-on-surface-variant">
          No scans recorded yet. Distribution telemetry appears automatically as websites are inspected.
        </div>
      ) : (
        <div
          className="flex h-2.5 w-full overflow-hidden rounded-sm border border-outline-variant bg-surface-container-lowest"
          role="img"
          aria-label={`Risk distribution across ${counts.total} scans: ${counts.safe} Safe, ${counts.suspicious} Suspicious, ${counts.malicious} Malicious, ${counts.notEvaluated} Not Evaluated`}
        >
          {segments
            .filter((seg) => seg.count > 0)
            .map((seg) => (
              <div
                key={seg.key}
                style={{ width: `${(seg.count / counts.total) * 100}%` }}
                className={`${seg.barClass} transition-all duration-200`}
                title={`${seg.label}: ${seg.count}`}
              />
            ))}
        </div>
      )}

      <div className="grid grid-cols-2 divide-x divide-y divide-outline-variant border border-outline-variant bg-surface-container-lowest sm:grid-cols-4 sm:divide-y-0">
        {segments.map((seg) => {
          const pct =
            counts.total > 0 ? Math.round((seg.count / counts.total) * 100) : 0;
          return (
            <div key={seg.key} className="flex flex-col justify-between px-3 py-2.5">
              <div className="flex items-center gap-1.5 font-mono text-[10px] uppercase leading-tight tracking-wider text-on-surface-variant">
                <span className={`h-2 w-2 shrink-0 rounded-full ${seg.dotClass}`} />
                <span>{seg.label}</span>
              </div>
              <p className="mt-1 font-mono text-base font-bold tabular-nums text-on-surface">
                {seg.count}{' '}
                <span className="text-[11px] font-normal text-outline">
                  ({pct}%)
                </span>
              </p>
            </div>
          );
        })}
      </div>
    </div>
  );
}
