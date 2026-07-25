import { useState } from 'react';
import { AlertTriangle, ShieldCheck, ShieldAlert, ShieldX } from 'lucide-react';
import type { SuspicionScore } from './types/StegoReport';

interface SuspicionGaugeProps {
  score: SuspicionScore;
}

export default function SuspicionGauge({ score }: SuspicionGaugeProps) {
  const [, setHoveredSegment] = useState<string | null>(null);

  const getCategoryConfig = (category: 'Low' | 'Medium' | 'High') => {
    switch (category) {
      case 'Low':
        return {
          color: '#22c55e',
          bg: 'bg-emerald-500/10',
          border: 'border-emerald-500/30',
          text: 'text-emerald-400',
          icon: ShieldCheck,
          label: 'Low Suspicion',
        };
      case 'Medium':
        return {
          color: '#f59e0b',
          bg: 'bg-amber-500/10',
          border: 'border-amber-500/30',
          text: 'text-amber-400',
          icon: ShieldAlert,
          label: 'Medium Suspicion',
        };
      case 'High':
        return {
          color: '#ef4444',
          bg: 'bg-red-500/10',
          border: 'border-red-500/30',
          text: 'text-red-400',
          icon: ShieldX,
          label: 'High Suspicion',
        };
    }
  };

  const config = getCategoryConfig(score.category);
  const Icon = config.icon;

  const radius = 80;
  const center = 100;
  const strokeWidth = 12;
  const normalizedScore = score.score / 100;
  const angle = normalizedScore * Math.PI;
  const startAngle = Math.PI;
  const endAngle = startAngle + angle;

  const polarToCartesian = (cx: number, cy: number, r: number, angle: number) => ({
    x: cx + r * Math.cos(angle),
    y: cy + r * Math.sin(angle),
  });

  const start = polarToCartesian(center, center, radius, startAngle);
  const end = polarToCartesian(center, center, radius, endAngle);
  const largeArcFlag = angle > Math.PI ? 1 : 0;

  const pathData = [
    `M ${start.x} ${start.y}`,
    `A ${radius} ${radius} 0 ${largeArcFlag} 1 ${end.x} ${end.y}`,
  ].join(' ');

  const segments = [
    { label: 'Metadata', value: score.metadataAnomalies, max: 10, color: '#94a3b8' },
    { label: 'Entropy', value: score.entropy, max: 25, color: '#38bdf8' },
    { label: 'LSB Balance', value: score.lsbBalance, max: 30, color: '#a855f7' },
    { label: 'Chi-Square', value: score.chiSquare, max: 20, color: '#f59e0b' },
    { label: 'RS Analysis', value: score.rsAnalysis, max: 20, color: '#ec4899' },
    { label: 'Pixels', value: score.pixelAnomalies, max: 15, color: '#22c55e' },
  ];

  return (
    <div className={`rounded-lg border ${config.border} ${config.bg} p-4`}>
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-slate-200">Suspicion Score</h3>
          <div className="mt-1 flex items-center gap-2">
            <Icon className={`h-5 w-5 ${config.text}`} />
            <span className={`text-lg font-bold ${config.text}`}>{config.label}</span>
          </div>
        </div>
        <div className="text-right">
          <span className="text-3xl font-bold font-mono text-slate-100">{score.score}</span>
          <span className="text-sm text-slate-500">/100</span>
        </div>
      </div>

      <div className="mt-4 flex justify-center">
        <svg width={200} height={140} viewBox="0 0 200 140">
          <path
            d="M 20 100 A 80 80 0 0 1 180 100"
            fill="none"
            stroke="#1f2c47"
            strokeWidth={strokeWidth}
            strokeLinecap="round"
          />
          <path
            d={pathData}
            fill="none"
            stroke={config.color}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            style={{ transition: 'all 0.5s ease-out' }}
          />
          <text x={center} y={center + 10} textAnchor="middle" fill="#e2e8f0" fontSize="24" fontWeight="bold">
            {score.score}
          </text>
          <text x={center} y={center + 28} textAnchor="middle" fill="#64748b" fontSize="10">
            / 100
          </text>
        </svg>
      </div>

      <div className="mt-4 space-y-1.5">
        {segments.map((seg) => {
          const percent = (seg.value / seg.max) * 100;
          return (
            <div
              key={seg.label}
              onMouseEnter={() => setHoveredSegment(seg.label)}
              onMouseLeave={() => setHoveredSegment(null)}
              className="flex items-center gap-2 text-xs"
            >
              <span className="w-20 text-slate-400">{seg.label}</span>
              <div className="flex-1 h-2 overflow-hidden rounded-full bg-ink">
                <div
                  className="h-full rounded-full transition-all"
                  style={{ width: `${percent}%`, backgroundColor: seg.color }}
                />
              </div>
              <span className="w-12 text-right font-mono text-slate-300">{seg.value}</span>
            </div>
          );
        })}
      </div>

      <div className="mt-3 rounded bg-ink/50 p-2 text-[11px] text-slate-500">
        <AlertTriangle className="mr-1 inline h-3 w-3" />
        Weighted composite score based on multiple indicators. Higher scores suggest more suspicious characteristics.
      </div>
    </div>
  );
}
