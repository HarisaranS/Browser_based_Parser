import { Loader2 } from 'lucide-react';

interface ProgressOverlayProps {
  stage: string;
  progress: number;
  message: string;
}

export default function ProgressOverlay({ stage, progress, message }: ProgressOverlayProps) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-ink/90 backdrop-blur-sm">
      <div className="w-full max-w-sm space-y-4 rounded-lg border border-edge bg-panel p-6">
        <div className="flex items-center gap-3">
          <Loader2 className="h-6 w-6 animate-spin text-accent" />
          <h3 className="text-sm font-semibold text-slate-200">Analyzing Image</h3>
        </div>
        <div className="space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-400">{stage}</span>
            <span className="font-mono text-slate-300">{Math.round(progress)}%</span>
          </div>
          <div className="h-2 w-full overflow-hidden rounded-full bg-ink">
            <div
              className="h-full rounded-full bg-accent transition-all duration-300"
              style={{ width: `${progress}%` }}
            />
          </div>
          <p className="text-xs text-slate-500">{message}</p>
        </div>
      </div>
    </div>
  );
}
