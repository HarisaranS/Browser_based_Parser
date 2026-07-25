import { Download, FileJson, FileSpreadsheet, Trash2 } from 'lucide-react';
import type { Finding } from '../parsers/types';
import { exportFindingsJson } from '../utils/exportJson';
import { exportFindingsCsv } from '../utils/exportCsv';

interface ExportBarProps {
  findings: Finding[];
  onClear: () => void;
}

export default function ExportBar({ findings, onClear }: ExportBarProps) {
  const disabled = findings.length === 0;
  return (
    <div className="flex items-center gap-2 rounded-lg border border-edge bg-panel px-3 py-2">
      <Download className="h-4 w-4 text-slate-400" />
      <span className="text-xs font-medium text-slate-300">Export</span>
      <div className="ml-auto flex gap-2">
        <button
          type="button"
          disabled={disabled}
          onClick={() => exportFindingsJson(findings)}
          className="inline-flex items-center gap-1.5 rounded border border-edge bg-ink px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-accent/60 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <FileJson className="h-3.5 w-3.5 text-accent" /> JSON
        </button>
        <button
          type="button"
          disabled={disabled}
          onClick={() => exportFindingsCsv(findings)}
          className="inline-flex items-center gap-1.5 rounded border border-edge bg-ink px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-accent/60 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <FileSpreadsheet className="h-3.5 w-3.5 text-emerald-400" /> CSV
        </button>
        <button
          type="button"
          disabled={disabled}
          onClick={() => {
            if (disabled) return;
            if (window.confirm('Clear all parsed findings? This resets the workbench to an empty state.')) {
              onClear();
            }
          }}
          className="inline-flex items-center gap-1.5 rounded border border-edge bg-ink px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-red-500/60 hover:text-red-300 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <Trash2 className="h-3.5 w-3.5 text-red-400" /> Clear
        </button>
      </div>
    </div>
  );
}
