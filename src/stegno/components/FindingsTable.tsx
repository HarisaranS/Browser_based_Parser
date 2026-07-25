import { useMemo, useState } from 'react';
import { ArrowDown, ArrowUp, ChevronDown, ChevronUp, Filter } from 'lucide-react';
import clsx from 'clsx';
import type { Finding } from '../parsers/types';

interface FindingsTableProps {
  findings: Finding[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}

export default function FindingsTable({ findings, selectedId, onSelect }: FindingsTableProps) {
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');
  const [techFilter, setTechFilter] = useState<string>('__all__');
  const [tacticFilter, setTacticFilter] = useState<string>('__all__');

  const techniques = useMemo(
    () => Array.from(new Set(findings.map((f) => f.attackTechnique).filter(Boolean))).sort(),
    [findings],
  );

  const tactics = useMemo(() => {
    const map = new Map<string, number>();
    for (const f of findings) {
      if (f.attackTechnique) {
        const key = f.forensicSignificance.match(/\(([^)]+)\)/)?.[1]?.split('/')[0].trim() ?? '';
        if (key) map.set(key, (map.get(key) ?? 0) + 1);
      }
    }
    return Array.from(map.entries()).sort((a, b) => b[1] - a[1]).map(([t]) => t);
  }, [findings]);

  const filtered = useMemo(() => {
    let result = findings;
    if (techFilter !== '__all__') {
      result = result.filter((f) => f.attackTechnique === techFilter);
    }
    if (tacticFilter !== '__all__') {
      result = result.filter((f) => f.forensicSignificance.includes(`(${tacticFilter}`));
    }
    const copy = [...result];
    copy.sort((a, b) => {
      const cmp = a.timestamp.localeCompare(b.timestamp);
      return sortDir === 'asc' ? cmp : -cmp;
    });
    return copy;
  }, [findings, sortDir, techFilter, tacticFilter]);

  const toggleSort = () => setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));

  const hasActiveFilters = techFilter !== '__all__' || tacticFilter !== '__all__';

  const clearFilters = () => {
    setTechFilter('__all__');
    setTacticFilter('__all__');
  };

  if (findings.length === 0) {
    return (
      <div className="rounded-lg border border-edge bg-panel p-8 text-center text-sm text-slate-400">
        No findings yet. Upload a <span className="font-mono">.lnk</span> or{' '}
        <span className="font-mono">.evtx</span> artifact to populate the table.
      </div>
    );
  }

  return (
    <div className="overflow-auto rounded-lg border border-edge bg-panel">
      {hasActiveFilters && (
        <div className="flex items-center gap-2 border-b border-edge bg-ink/60 px-3 py-1.5">
          <Filter className="h-3 w-3 text-accent" />
          <span className="text-[11px] text-slate-400">
            Showing {filtered.length} of {findings.length}
          </span>
          <button
            type="button"
            onClick={clearFilters}
            className="ml-auto text-[11px] text-slate-500 hover:text-slate-300"
          >
            Clear filters
          </button>
        </div>
      )}
      <div className="flex items-center gap-2 border-b border-edge px-3 py-1.5">
        <Filter className="h-3 w-3 text-slate-500" />
        <select
          value={techFilter}
          onChange={(e) => setTechFilter(e.target.value)}
          className="rounded border border-edge bg-ink px-1.5 py-0.5 text-[11px] text-slate-200 outline-none focus:border-accent/60"
        >
          <option value="__all__">All techniques</option>
          {techniques.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
        <select
          value={tacticFilter}
          onChange={(e) => setTacticFilter(e.target.value)}
          className="rounded border border-edge bg-ink px-1.5 py-0.5 text-[11px] text-slate-200 outline-none focus:border-accent/60"
        >
          <option value="__all__">All tactics</option>
          {tactics.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
      </div>
      <table className="min-w-full divide-y divide-edge text-xs">
        <thead className="sticky top-0 bg-ink/95 text-slate-300 backdrop-blur">
          <tr>
            <th className="cursor-pointer select-none px-3 py-2 text-left font-semibold" onClick={toggleSort}>
              <span className="inline-flex items-center gap-1">
                Timestamp
                {sortDir === 'asc' ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />}
              </span>
            </th>
            <th className="px-3 py-2 text-left font-semibold">Artifact</th>
            <th className="px-3 py-2 text-left font-semibold">Field</th>
            <th className="px-3 py-2 text-left font-semibold">Value</th>
            <th className="px-3 py-2 text-left font-semibold">Technique</th>
            <th className="px-3 py-2 text-left font-semibold">Forensic Significance</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-edge">
          {filtered.map((f) => (
            <tr
              key={f.id}
              onClick={() => onSelect(f.id)}
              className={clsx(
                'cursor-pointer align-top transition-colors hover:bg-accent/5',
                selectedId === f.id ? 'bg-accent/15' : '',
              )}
            >
              <td className="whitespace-nowrap px-3 py-2 font-mono text-slate-300">{f.timestamp}</td>
              <td className="px-3 py-2">
                <span
                  className={clsx(
                    'rounded px-1.5 py-0.5 font-mono text-[10px] font-bold',
                    f.artifactType === 'LNK' ? 'bg-sky-500/20 text-sky-300' : 'bg-violet-500/20 text-violet-300',
                  )}
                >
                  {f.artifactType}
                </span>
              </td>
              <td className="px-3 py-2 font-medium text-slate-200">{f.field}</td>
              <td className="max-w-xs px-3 py-2 font-mono text-emerald-300 break-words">{f.value}</td>
              <td className="px-3 py-2">
                {f.attackTechnique ? (
                  <span className="rounded bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                    {f.attackTechnique}
                  </span>
                ) : (
                  <span className="text-slate-600">—</span>
                )}
              </td>
              <td className="px-3 py-2 text-slate-400">{f.forensicSignificance}</td>
            </tr>
          ))}
          {filtered.length === 0 && (
            <tr>
              <td colSpan={6} className="px-3 py-6 text-center text-xs text-slate-500">
                No findings match the current filters.
              </td>
            </tr>
          )}
        </tbody>
      </table>
      <div className="flex items-center justify-between border-t border-edge px-3 py-1.5 text-[11px] text-slate-500">
        <span>
          {filtered.length} finding{filtered.length === 1 ? '' : 's'}
          {hasActiveFilters && <span className="text-slate-600"> (filtered from {findings.length})</span>}
        </span>
        <span className="inline-flex items-center gap-1">
          {sortDir === 'asc' ? <ChevronUp className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
          {sortDir === 'asc' ? 'oldest first' : 'newest first'}
        </span>
      </div>
    </div>
  );
}
