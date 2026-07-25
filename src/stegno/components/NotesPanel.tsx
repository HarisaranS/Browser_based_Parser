import { FileText, Hash, Clock, Boxes, Info } from 'lucide-react';
import clsx from 'clsx';
import type { Finding } from '../parsers/types';
import AttackTagPicker from './AttackTagPicker';

interface NotesPanelProps {
  finding: Finding | null;
  onUpdate: (id: string, patch: Partial<Finding>) => void;
}

export default function NotesPanel({ finding, onUpdate }: NotesPanelProps) {
  if (!finding) {
    return (
      <div className="flex h-full flex-col items-center justify-center rounded-lg border border-edge bg-panel p-6 text-center text-sm text-slate-500">
        <FileText className="mb-2 h-7 w-7 text-slate-600" />
        Select a finding from the table to add analyst notes and tag an attack technique.
      </div>
    );
  }

  return (
    <div className="space-y-4 rounded-lg border border-edge bg-panel p-4">
      <div>
        <div className="mb-2 flex items-center gap-2">
          <span
            className={clsx(
              'rounded px-1.5 py-0.5 font-mono text-[10px] font-bold',
              finding.artifactType === 'LNK'
                ? 'bg-sky-500/20 text-sky-300'
                : 'bg-violet-500/20 text-violet-300',
            )}
          >
            {finding.artifactType}
          </span>
          <span className="text-sm font-semibold text-slate-100">{finding.field}</span>
        </div>
        <dl className="space-y-1.5 text-xs">
          <div className="flex gap-2">
            <dt className="flex w-24 items-center gap-1 text-slate-500">
              <Hash className="h-3 w-3" /> Source
            </dt>
            <dd className="font-mono text-slate-300">{finding.sourceFile}</dd>
          </div>
          <div className="flex gap-2">
            <dt className="flex w-24 items-center gap-1 text-slate-500">
              <Clock className="h-3 w-3" /> Timestamp
            </dt>
            <dd className="font-mono text-slate-300">{finding.timestamp}</dd>
          </div>
          <div className="flex gap-2">
            <dt className="flex w-24 items-center gap-1 text-slate-500">
              <Boxes className="h-3 w-3" /> Value
            </dt>
            <dd className="break-words font-mono text-emerald-300">{finding.value}</dd>
          </div>
        </dl>
      </div>

      <div className="rounded border border-edge bg-ink/60 p-2">
        <div className="mb-1 flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wide text-slate-400">
          <Info className="h-3 w-3" /> Forensic Significance
        </div>
        <p className="text-xs leading-relaxed text-slate-400">{finding.forensicSignificance}</p>
      </div>

      <AttackTagPicker
        value={finding.attackTechnique}
        onChange={(t) => onUpdate(finding.id, { attackTechnique: t })}
      />

      <div>
        <label className="mb-1 block text-[11px] font-semibold uppercase tracking-wide text-slate-400">
          Analyst Note
        </label>
        <textarea
          value={finding.analystNote ?? ''}
          onChange={(e) => onUpdate(finding.id, { analystNote: e.target.value })}
          rows={4}
          placeholder="Document your analysis, hypothesis, or correlation here…"
          className="w-full resize-y rounded border border-edge bg-ink px-2 py-1.5 text-xs text-slate-200 outline-none placeholder:text-slate-600 focus:border-accent/60"
        />
      </div>
    </div>
  );
}
