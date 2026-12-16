import type { RiskVerdict } from '@/shared/types';
import { getVerdictMeta } from './verdictMeta';

interface RiskGaugeProps {
  score: number | null;
  verdict: RiskVerdict;
  confidence?: number | null;
  compact?: boolean;
}

export function RiskGauge({
  score,
  verdict,
  confidence = null,
  compact = false,
}: RiskGaugeProps) {
  const meta = getVerdictMeta(verdict);
  const radius = compact ? 34 : 44;
  const strokeWidth = compact ? 6 : 7;
  const padding = 4;
  const circumference = Math.PI * radius;
  const clamped = score === null ? 0 : Math.min(100, Math.max(0, score));
  const dashOffset = circumference - (clamped / 100) * circumference;

  const width = (radius + strokeWidth + padding) * 2;
  const height = radius + strokeWidth + padding + 10;
  const cx = width / 2;
  const cy = radius + strokeWidth / 2 + padding;

  const theta = (clamped / 100) * Math.PI;
  const markerX = cx - radius * Math.cos(theta);
  const markerY = cy - radius * Math.sin(theta);

  const trackColor =
    score === null ? '#22252B' : verdict === 'low' ? '#134E3A' : '#22252B';

  return (
    <div className="flex flex-col items-center">
      <svg
        width={width}
        height={height}
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={
          score === null
            ? 'Risk score not evaluated'
            : `Risk score ${score} out of 100`
        }
      >
        <path
          d={`M ${cx - radius} ${cy} A ${radius} ${radius} 0 0 1 ${cx + radius} ${cy}`}
          fill="none"
          stroke={trackColor}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={score === null ? '4 4' : undefined}
        />
        {score !== null && clamped > 0 && (
          <path
            d={`M ${cx - radius} ${cy} A ${radius} ${radius} 0 0 1 ${cx + radius} ${cy}`}
            fill="none"
            stroke={meta.strokeColor}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
            className="transition-all duration-300 ease-out"
          />
        )}
        {score !== null && (
          <circle
            cx={markerX}
            cy={markerY}
            r={compact ? 3.5 : 4.5}
            fill={meta.strokeColor}
            stroke="#0B0D10"
            strokeWidth={1.5}
          />
        )}
      </svg>

      <div className={compact ? '-mt-2 text-center' : '-mt-3 text-center'}>
        <p
          className={`font-mono font-bold tabular-nums tracking-tight ${
            compact ? 'text-[15px]' : 'text-xl'
          } ${score === null ? 'text-on-surface-variant' : meta.textColor}`}
        >
          {score === null ? '— / 100' : `${score} / 100`}
        </p>
        <p className="mt-0.5 font-mono text-[10px] uppercase tracking-wider text-outline">
          {confidence === null || confidence === undefined
            ? 'Confidence: N/A'
            : `Confidence: ${confidence}%`}
        </p>
      </div>
    </div>
  );
}
