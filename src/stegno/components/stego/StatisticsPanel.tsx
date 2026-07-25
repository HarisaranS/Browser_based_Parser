import { BarChart3, Minus, Maximize, TrendingUp } from 'lucide-react';
import type { PixelStats } from './types/StegoReport';

interface StatisticsPanelProps {
  stats: PixelStats;
  entropy: { overall: number; r: number; g: number; b: number };
}

export default function StatisticsPanel({ stats, entropy }: StatisticsPanelProps) {
  return (
    <div className="rounded-lg border border-edge bg-panel p-4">
      <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200">
        <BarChart3 className="h-4 w-4 text-accent" />
        Pixel Statistics
      </h3>
      <div className="grid grid-cols-2 gap-3">
        <StatCard label="Total Pixels" value={stats.totalPixels.toLocaleString()} />
        <StatCard label="Avg Red" value={stats.averageR.toFixed(1)} mono />
        <StatCard label="Avg Green" value={stats.averageG.toFixed(1)} mono />
        <StatCard label="Avg Blue" value={stats.averageB.toFixed(1)} mono />
        <StatCard label="Min Red" value={String(stats.minR)} icon={<Minus className="h-3 w-3" />} mono />
        <StatCard label="Max Red" value={String(stats.maxR)} icon={<Maximize className="h-3 w-3" />} mono />
        <StatCard label="Min Green" value={String(stats.minG)} icon={<Minus className="h-3 w-3" />} mono />
        <StatCard label="Max Green" value={String(stats.maxG)} icon={<Maximize className="h-3 w-3" />} mono />
        <StatCard label="Min Blue" value={String(stats.minB)} icon={<Minus className="h-3 w-3" />} mono />
        <StatCard label="Max Blue" value={String(stats.maxB)} icon={<Maximize className="h-3 w-3" />} mono />
        <StatCard label="Entropy (R)" value={entropy.r.toFixed(4)} icon={<TrendingUp className="h-3 w-3" />} mono />
        <StatCard label="Entropy (G)" value={entropy.g.toFixed(4)} icon={<TrendingUp className="h-3 w-3" />} mono />
        <StatCard label="Entropy (B)" value={entropy.b.toFixed(4)} icon={<TrendingUp className="h-3 w-3" />} mono />
        <StatCard label="Overall Entropy" value={entropy.overall.toFixed(4)} icon={<TrendingUp className="h-3 w-3" />} mono />
      </div>
    </div>
  );
}

function StatCard({
  label,
  value,
  mono,
  icon,
}: {
  label: string;
  value: string;
  mono?: boolean;
  icon?: React.ReactNode;
}) {
  return (
    <div className="rounded bg-ink/50 p-2">
      <p className="text-[10px] text-slate-500">{label}</p>
      <p className={`flex items-center gap-1 font-mono text-sm text-slate-200 ${mono ? '' : ''}`}>
        {icon}
        {value}
      </p>
    </div>
  );
}
