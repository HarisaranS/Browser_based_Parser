import { useState, useMemo } from 'react';
import { BarChart3 } from 'lucide-react';
import type { HistogramData } from './types/StegoReport';

interface HistogramProps {
  histograms: HistogramData[];
  width?: number;
  height?: number;
}

const CHANNEL_COLORS: Record<string, string> = {
  R: '#ef4444',
  G: '#22c55e',
  B: '#3b82f6',
  luminance: '#94a3b8',
};

export default function Histogram({ histograms, width = 500, height = 200 }: HistogramProps) {
  const [activeChannels, setActiveChannels] = useState<Set<string>>(new Set(['R', 'G', 'B']));
  const [hoverValue, setHoverValue] = useState<{ x: number; r: number; g: number; b: number; l: number } | null>(null);

  const combined = useMemo(() => {
    const combined = new Array(256).fill(0);
    for (const h of histograms) {
      if (h.channel !== 'luminance') {
        for (let i = 0; i < 256; i++) {
          combined[i] += h.values[i];
        }
      }
    }
    return combined;
  }, [histograms]);

  const maxValue = useMemo(() => {
    let max = 0;
    for (const h of histograms) {
      if (activeChannels.has(h.channel) || (h.channel === 'luminance' && activeChannels.has('luminance'))) {
        for (let i = 0; i < 256; i++) {
          max = Math.max(max, h.values[i], combined[i]);
        }
      }
    }
    return max;
  }, [histograms, activeChannels, combined]);

  const toggleChannel = (channel: string) => {
    setActiveChannels((prev) => {
      const next = new Set(prev);
      if (next.has(channel)) {
        next.delete(channel);
      } else {
        next.add(channel);
      }
      return next;
    });
  };

  const renderBars = () => {
    const bars: React.ReactNode[] = [];
    const barWidth = width / 256;

    for (let i = 0; i < 256; i++) {
      const hist = histograms.find((h) => h.channel === 'R');
      if (!hist) continue;

      const rVal = activeChannels.has('R') ? hist.values[i] / maxValue : 0;
      const gVal = activeChannels.has('G') ? histograms.find(h => h.channel === 'G')!.values[i] / maxValue : 0;
      const bVal = activeChannels.has('B') ? histograms.find(h => h.channel === 'B')!.values[i] / maxValue : 0;

      const totalHeight = height - 30;

      bars.push(
        <rect
          key={`r-${i}`}
          x={i * barWidth}
          y={totalHeight - rVal * totalHeight}
          width={barWidth}
          height={rVal * totalHeight}
          fill={CHANNEL_COLORS.R}
          opacity={0.7}
          onMouseEnter={() => setHoverValue({ x: i, r: hist.values[i], g: histograms.find(h => h.channel === 'G')!.values[i], b: histograms.find(h => h.channel === 'B')!.values[i], l: histograms.find(h => h.channel === 'luminance')!.values[i] })}
          onMouseLeave={() => setHoverValue(null)}
        />,
      );
      bars.push(
        <rect
          key={`g-${i}`}
          x={i * barWidth}
          y={totalHeight - gVal * totalHeight}
          width={barWidth}
          height={gVal * totalHeight}
          fill={CHANNEL_COLORS.G}
          opacity={0.7}
        />,
      );
      bars.push(
        <rect
          key={`b-${i}`}
          x={i * barWidth}
          y={totalHeight - bVal * totalHeight}
          width={barWidth}
          height={bVal * totalHeight}
          fill={CHANNEL_COLORS.B}
          opacity={0.7}
        />,
      );
    }

    return bars;
  };

  return (
    <div className="rounded-lg border border-edge bg-panel p-4">
      <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200">
        <BarChart3 className="h-4 w-4 text-accent" />
        RGB Histogram
      </h3>
      <p className="mb-3 text-xs text-slate-500">
        Distribution of pixel intensity values across color channels.
      </p>

      <div className="mb-3 flex flex-wrap gap-2">
        {(['R', 'G', 'B', 'luminance'] as const).map((ch) => (
          <button
            key={ch}
            onClick={() => toggleChannel(ch)}
            className={`flex items-center gap-1.5 rounded px-2 py-1 text-xs transition-colors ${
              activeChannels.has(ch)
                ? 'bg-ink text-slate-200 ring-1 ring-edge'
                : 'text-slate-500 hover:text-slate-300'
            }`}
          >
            <span className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: CHANNEL_COLORS[ch] }} />
            {ch.toUpperCase()}
          </button>
        ))}
      </div>

      <div className="relative overflow-x-auto">
        <svg
          width={width}
          height={height}
          className="bg-ink"
          preserveAspectRatio="none"
        >
          {renderBars()}
          {hoverValue && (
            <g>
              <line
                x1={(hoverValue.x / 256) * width}
                y1={0}
                x2={(hoverValue.x / 256) * width}
                y2={height - 30}
                stroke="#38bdf8"
                strokeWidth={1}
                strokeDasharray="4 2"
              />
              <rect
                x={Math.min(hoverValue.x * (width / 256) + 10, width - 150)}
                y={10}
                width={140}
                height={60}
                fill="#111a2e"
                stroke="#1f2c47"
                rx={4}
              />
              <text x={Math.min(hoverValue.x * (width / 256) + 15, width - 145)} y={25} fill="#e2e8f0" fontSize="10" fontFamily="monospace">
                Value: {hoverValue.x}
              </text>
              <text x={Math.min(hoverValue.x * (width / 256) + 15, width - 145)} y={38} fill="#ef4444" fontSize="10" fontFamily="monospace">
                R: {hoverValue.r.toLocaleString()}
              </text>
              <text x={Math.min(hoverValue.x * (width / 256) + 15, width - 145)} y={51} fill="#22c55e" fontSize="10" fontFamily="monospace">
                G: {hoverValue.g.toLocaleString()}
              </text>
              <text x={Math.min(hoverValue.x * (width / 256) + 15, width - 145)} y={64} fill="#3b82f6" fontSize="10" fontFamily="monospace">
                B: {hoverValue.b.toLocaleString()}
              </text>
            </g>
          )}
        </svg>
      </div>
    </div>
  );
}
