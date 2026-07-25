import { useMemo, useState } from 'react';
import { Search, Sparkles, Tag } from 'lucide-react';
import clsx from 'clsx';
import techniquesData from '../data/attackTechniques.json';
import type { AttackTechnique } from '../parsers/types';

interface AttackTagPickerProps {
  value?: string;
  onChange: (technique: string | undefined) => void;
}

export default function AttackTagPicker({ value, onChange }: AttackTagPickerProps) {
  const techniques = techniquesData as AttackTechnique[];
  const [query, setQuery] = useState('');
  const [open, setOpen] = useState(false);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return techniques;
    return techniques.filter(
      (t) =>
        t.id.toLowerCase().includes(q) ||
        t.name.toLowerCase().includes(q) ||
        t.tactic.toLowerCase().includes(q),
    );
  }, [query, techniques]);

  const selected = techniques.find((t) => t.id === value);

  return (
    <div className="relative">
      <label className="mb-1 flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wide text-slate-400">
        <Tag className="h-3 w-3" /> Attack Technique (MITRE ATT&amp;CK)
      </label>
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center justify-between rounded border border-edge bg-ink px-2 py-1.5 text-left text-xs text-slate-200 hover:border-accent/60"
      >
        <span className={clsx('flex items-center gap-1.5', selected ? 'font-mono text-amber-300' : 'text-slate-500')}>
          {selected ? (
            <>
              <span title="Auto-suggested from event classification">
                <Sparkles className="h-3 w-3 text-sky-400" />
              </span>
              <span>
                {selected.id} · {selected.tactic}
              </span>
            </>
          ) : (
            <span>Assign technique…</span>
          )}
        </span>
        <span className="text-slate-500">▾</span>
      </button>
      {open && (
        <div className="absolute z-20 mt-1 w-full rounded border border-edge bg-panel shadow-xl">
          <div className="flex items-center gap-2 border-b border-edge px-2 py-1.5">
            <Search className="h-3.5 w-3.5 text-slate-500" />
            <input
              autoFocus
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter T-codes, name, tactic…"
              className="w-full bg-transparent text-xs text-slate-200 outline-none placeholder:text-slate-600"
            />
          </div>
          <ul className="max-h-56 overflow-auto py-1">
            <li>
              <button
                type="button"
                onClick={() => {
                  onChange(undefined);
                  setOpen(false);
                }}
                className="w-full px-3 py-1.5 text-left text-xs text-slate-400 hover:bg-accent/10"
              >
                — Clear technique —
              </button>
            </li>
            {filtered.map((t) => (
              <li key={t.id}>
                <button
                  type="button"
                  onClick={() => {
                    onChange(t.id);
                    setOpen(false);
                    setQuery('');
                  }}
                  className={clsx(
                    'w-full px-3 py-1.5 text-left text-xs hover:bg-accent/10',
                    value === t.id && 'bg-accent/10',
                  )}
                >
                  <span className="font-mono text-amber-300">{t.id}</span>{' '}
                  <span className="text-slate-300">{t.name}</span>
                  <span className="ml-1 text-[10px] text-slate-500">({t.tactic})</span>
                </button>
              </li>
            ))}
            {filtered.length === 0 && (
              <li className="px-3 py-2 text-xs text-slate-500">No matching techniques.</li>
            )}
          </ul>
        </div>
      )}
    </div>
  );
}
