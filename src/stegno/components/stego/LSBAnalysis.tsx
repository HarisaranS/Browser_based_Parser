import { Activity } from 'lucide-react';
import type { LSBResult } from './types/StegoReport';

interface LSBAnalysisProps {
  analysis: LSBResult[];
}

export default function LSBAnalysis({ analysis }: LSBAnalysisProps) {
  const getDeviationColor = (dev: number) => {
    if (dev < 0.5) return 'text-emerald-400';
    if (dev < 1.0) return 'text-amber-400';
    return 'text-red-400';
  };

  return (
    <div className="rounded-lg border border-edge bg-panel p-4">
      <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200">
        <Activity className="h-4 w-4 text-accent" />
        Least Significant Bit (LSB) Analysis
      </h3>
      <p className="mb-3 text-xs text-slate-500">
        Analysis of the least significant bit distribution in each RGB channel. Balanced distributions may indicate LSB steganography.
      </p>
      <div className="space-y-3">
        {analysis.map((lsb) => (
          <div key={lsb.channel} className="rounded bg-ink/50 p-3">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-medium text-slate-300">
                {lsb.channel} Channel
              </span>
              <span className={`text-xs font-mono ${getDeviationColor(lsb.deviation)}`}>
                Deviation: {lsb.deviation.toFixed(3)}%
              </span>
            </div>
            <div className="space-y-2">
              <div className="flex items-center gap-2">
                <span className="w-16 text-[11px] text-slate-500">0</span>
                <div className="flex-1 h-4 overflow-hidden rounded-full bg-ink">
                  <div
                    className="h-full bg-slate-500 transition-all"
                    style={{ width: `${lsb.zeroPercent}%` }}
                  />
                </div>
                <span className="w-16 text-right font-mono text-[11px] text-slate-400">
                  {lsb.zeroPercent.toFixed(1)}%
                </span>
              </div>
              <div className="flex items-center gap-2">
                <span className="w-16 text-[11px] text-slate-500">1</span>
                <div className="flex-1 h-4 overflow-hidden rounded-full bg-ink">
                  <div
                    className="h-full bg-accent transition-all"
                    style={{ width: `${lsb.onePercent}%` }}
                  />
                </div>
                <span className="w-16 text-right font-mono text-[11px] text-slate-400">
                  {lsb.onePercent.toFixed(1)}%
                </span>
              </div>
            </div>
            <div className="mt-2 flex gap-4 text-[10px] text-slate-500">
              <span>Zero Count: <span className="font-mono text-slate-300">{lsb.zeroCount.toLocaleString()}</span></span>
              <span>One Count: <span className="font-mono text-slate-300">{lsb.oneCount.toLocaleString()}</span></span>
              <span>Expected: <span className="font-mono text-slate-300">{lsb.expectedRatio}%</span></span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
