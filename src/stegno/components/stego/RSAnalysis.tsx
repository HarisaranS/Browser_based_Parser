import { Activity } from 'lucide-react';
import type { RSResult } from './types/StegoReport';

interface RSAnalysisProps {
  analysis: RSResult;
}

export default function RSAnalysis({ analysis }: RSAnalysisProps) {
  const getInterpretationColor = (interp: string) => {
    switch (interp) {
      case 'High': return 'text-red-400';
      case 'Medium': return 'text-amber-400';
      default: return 'text-emerald-400';
    }
  };

  const totalGroups = analysis.regularGroups + analysis.singularGroups + analysis.unusableGroups;
  const regularPercent = totalGroups > 0 ? ((analysis.regularGroups / totalGroups) * 100).toFixed(1) : '0.0';
  const singularPercent = totalGroups > 0 ? ((analysis.singularGroups / totalGroups) * 100).toFixed(1) : '0.0';
  const unusablePercent = totalGroups > 0 ? ((analysis.unusableGroups / totalGroups) * 100).toFixed(1) : '0.0';

  return (
    <div className="rounded-lg border border-edge bg-panel p-4">
      <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200">
        <Activity className="h-4 w-4 text-accent" />
        RS Analysis (Regular/Singular)
      </h3>
      <p className="mb-3 text-xs text-slate-500">
        RS analysis estimates the embedding rate by comparing regular and singular pixel groups. High imbalance suggests LSB steganography.
      </p>

      <div className="mb-4 grid grid-cols-2 gap-3">
        <div className="rounded bg-ink/50 p-3">
          <p className="text-[11px] text-slate-500">Embedding Rate</p>
          <p className="text-lg font-bold text-slate-200">
            {(analysis.embeddingRate * 100).toFixed(1)}%
          </p>
        </div>
        <div className="rounded bg-ink/50 p-3">
          <p className="text-[11px] text-slate-500">Estimated Capacity</p>
          <p className="text-lg font-bold text-slate-200">
            {analysis.estimatedCapacity.toLocaleString()} bytes
          </p>
        </div>
      </div>

      <div className="mb-3">
        <p className="mb-2 text-xs font-medium text-slate-400">Group Distribution</p>
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <span className="w-20 text-[11px] text-slate-500">Regular</span>
            <div className="flex-1 h-4 overflow-hidden rounded-full bg-ink">
              <div
                className="h-full bg-emerald-500 transition-all"
                style={{ width: `${regularPercent}%` }}
              />
            </div>
            <span className="w-24 text-right font-mono text-[11px] text-slate-400">
              {regularPercent}% ({analysis.regularGroups.toLocaleString()})
            </span>
          </div>
          <div className="flex items-center gap-2">
            <span className="w-20 text-[11px] text-slate-500">Singular</span>
            <div className="flex-1 h-4 overflow-hidden rounded-full bg-ink">
              <div
                className="h-full bg-amber-500 transition-all"
                style={{ width: `${singularPercent}%` }}
              />
            </div>
            <span className="w-24 text-right font-mono text-[11px] text-slate-400">
              {singularPercent}% ({analysis.singularGroups.toLocaleString()})
            </span>
          </div>
          <div className="flex items-center gap-2">
            <span className="w-20 text-[11px] text-slate-500">Unusable</span>
            <div className="flex-1 h-4 overflow-hidden rounded-full bg-ink">
              <div
                className="h-full bg-slate-600 transition-all"
                style={{ width: `${unusablePercent}%` }}
              />
            </div>
            <span className="w-24 text-right font-mono text-[11px] text-slate-400">
              {unusablePercent}% ({analysis.unusableGroups.toLocaleString()})
            </span>
          </div>
        </div>
      </div>

      <div className="rounded bg-ink/50 p-3">
        <div className="flex items-center justify-between">
          <span className="text-xs text-slate-500">Interpretation</span>
          <span className={`text-sm font-semibold ${getInterpretationColor(analysis.interpretation)}`}>
            {analysis.interpretation} Suspicion
          </span>
        </div>
        <p className="mt-1 text-[11px] text-slate-500">
          Based on regular/singular group imbalance
        </p>
      </div>
    </div>
  );
}
