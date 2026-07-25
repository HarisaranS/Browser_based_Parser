import { useMemo, useState } from 'react';
import { Search, ArrowUpDown, ChevronDown, ChevronUp, StickyNote, Tag, X } from 'lucide-react';
import { useForensicStore } from '../store';
import type { ArtifactType, Severity } from '../types';

const TYPE_BG: Record<string, string> = {
  lnk: 'bg-sky-500/10 text-sky-400',
  registry: 'bg-amber-500/10 text-amber-400',
  evtx: 'bg-rose-500/10 text-rose-400',
  prefetch: 'bg-emerald-500/10 text-emerald-400',
  image: 'bg-purple-500/10 text-purple-400',
  unknown: 'bg-[#232730] text-[#9CA3AF]',
};

const SEVERITY_BG: Record<string, string> = {
  critical: 'bg-rose-500/15 text-rose-400',
  high: 'bg-amber-500/15 text-amber-400',
  medium: 'bg-yellow-500/15 text-yellow-400',
  low: 'bg-emerald-500/15 text-emerald-400',
  info: 'bg-sky-500/15 text-sky-400',
};

const ARTIFACT_TYPES: { value: ArtifactType | 'all'; label: string }[] = [
  { value: 'all', label: 'All Types' },
  { value: 'evtx', label: 'EVTX' },
  { value: 'lnk', label: 'LNK' },
  { value: 'registry', label: 'Registry' },
  { value: 'prefetch', label: 'Prefetch' },
  { value: 'image', label: 'Image' },
];

const SEVERITIES: { value: Severity | 'all'; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
  { value: 'info', label: 'Info' },
];

const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export function FindingsMatrix() {
  const {
    records, searchQuery, setSearchQuery,
    filterType, setFilterType, filterSeverity, setFilterSeverity,
    sortField, sortDir, setSortField, toggleSortDir,
    highlightedEntity, setHighlightedEntity,
    expandedRecordId, setExpandedRecordId,
  } = useForensicStore();

  const filtered = useMemo(() => {
    let result = [...records];

    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      result = result.filter(
        (r) =>
          r.extractedField.toLowerCase().includes(q) ||
          r.value.toLowerCase().includes(q) ||
          r.forensicSignificance.toLowerCase().includes(q) ||
          r.sourceFile.toLowerCase().includes(q)
      );
    }

    if (filterType !== 'all') {
      result = result.filter((r) => r.artifactType === filterType);
    }

    if (filterSeverity !== 'all') {
      result = result.filter((r) => r.severity === filterSeverity);
    }

    if (highlightedEntity) {
      const le = highlightedEntity.toLowerCase();
      result = result.filter(
        (r) =>
          r.value.toLowerCase().includes(le) ||
          r.extractedField.toLowerCase().includes(le) ||
          r.sourceFile.toLowerCase().includes(le)
      );
    }

    result.sort((a, b) => {
      let cmp = 0;
      if (sortField === 'severity') {
        cmp = (SEV_ORDER[a.severity] ?? 4) - (SEV_ORDER[b.severity] ?? 4);
      } else if (sortField === 'timestamp') {
        cmp = a.timestamp.localeCompare(b.timestamp);
      } else if (sortField === 'artifactType') {
        cmp = a.artifactType.localeCompare(b.artifactType);
      } else {
        cmp = a.extractedField.localeCompare(b.extractedField);
      }
      return sortDir === 'asc' ? cmp : -cmp;
    });

    return result;
  }, [records, searchQuery, filterType, filterSeverity, highlightedEntity, sortField, sortDir]);

  const [noteInput, setNoteInput] = useState('');
  const [mitreInput, setMitreInput] = useState('');

  const handleAddNote = (findingId: string) => {
    if (!noteInput.trim()) return;
    addNoteToRecord(findingId, noteInput.trim());
    setNoteInput('');
  };

  const handleAddTag = (findingId: string) => {
    if (!mitreInput.trim()) return;
    const code = mitreInput.trim().toUpperCase();
    if (!/^T\d{4}(\.\d{3})?$/.test(code)) { setMitreInput(''); return; }
    addMitreTagToRecord(findingId, code, code, 0.8);
    setMitreInput('');
  };

  const SortIcon = ({ field }: { field: string }) => {
    if (sortField !== field) return <ArrowUpDown className="w-3 h-3 text-[#6B7280]" />;
    return sortDir === 'asc' ? <ChevronUp className="w-3 h-3 text-[#00E676]" /> : <ChevronDown className="w-3 h-3 text-[#00E676]" />;
  };

  return (
    <div className="space-y-4">
      {/* Filters */}
      <div className="flex items-center gap-3 flex-wrap">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-[#6B7280] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search findings..."
            className="w-full bg-[#15171C] border border-[#2A2E38] text-[#F0F2F5] text-sm rounded pl-9 pr-3 py-2 focus:border-[#00E676] focus:ring-0 outline-none"
          />
        </div>

        <select
          value={filterType}
          onChange={(e) => setFilterType(e.target.value as ArtifactType | 'all')}
          className="bg-[#15171C] border border-[#2A2E38] text-[#9CA3AF] text-sm rounded px-3 py-2 focus:border-[#00E676] outline-none appearance-none cursor-pointer"
        >
          {ARTIFACT_TYPES.map((t) => (
            <option key={t.value} value={t.value}>{t.label}</option>
          ))}
        </select>

        <select
          value={filterSeverity}
          onChange={(e) => setFilterSeverity(e.target.value as Severity | 'all')}
          className="bg-[#15171C] border border-[#2A2E38] text-[#9CA3AF] text-sm rounded px-3 py-2 focus:border-[#00E676] outline-none appearance-none cursor-pointer"
        >
          {SEVERITIES.map((s) => (
            <option key={s.value} value={s.value}>{s.label}</option>
          ))}
        </select>

        <span className="text-[10px] text-[#6B7280] font-mono whitespace-nowrap">
          {filtered.length} / {records.length} records
        </span>
      </div>

      {/* Table */}
      {records.length === 0 ? (
        <div className="flex items-center justify-center h-40 text-[#6B7280] text-sm">
          No findings to display.
        </div>
      ) : (
        <div className="bg-[#15171C] border border-[#2A2E38] rounded overflow-hidden overflow-x-auto">
          <table className="w-full text-sm min-w-[900px]">
            <thead>
              <tr className="bg-[#1C1F26] text-[#9CA3AF] text-xs uppercase tracking-wider">
                <th className="px-4 py-2.5 text-left font-medium cursor-pointer hover:text-[#F0F2F5]" onClick={() => { setSortField('timestamp'); toggleSortDir(); }}>
                  <span className="flex items-center gap-1.5">Timestamp <SortIcon field="timestamp" /></span>
                </th>
                <th className="px-4 py-2.5 text-left font-medium cursor-pointer hover:text-[#F0F2F5]" onClick={() => { setSortField('artifactType'); toggleSortDir(); }}>
                  <span className="flex items-center gap-1.5">Type <SortIcon field="artifactType" /></span>
                </th>
                <th className="px-4 py-2.5 text-left font-medium cursor-pointer hover:text-[#F0F2F5]" onClick={() => { setSortField('extractedField'); toggleSortDir(); }}>
                  <span className="flex items-center gap-1.5">Field <SortIcon field="extractedField" /></span>
                </th>
                <th className="px-4 py-2.5 text-left font-medium">Value</th>
                <th className="px-4 py-2.5 text-left font-medium">Forensic Significance</th>
                <th className="px-4 py-2.5 text-left font-medium cursor-pointer hover:text-[#F0F2F5]" onClick={() => { setSortField('severity'); toggleSortDir(); }}>
                  <span className="flex items-center gap-1.5">Severity <SortIcon field="severity" /></span>
                </th>
                <th className="px-4 py-2.5 text-left font-medium">MITRE</th>
                <th className="px-4 py-2.5 text-left font-medium">Source</th>
                <th className="px-4 py-2.5 w-10"></th>
              </tr>
            </thead>
            <tbody>
              {filtered.flatMap((r) => {
                const expanded = expandedRecordId === r.id;
                const rows = [
                  <tr key={r.id} className={`border-t border-[#2A2E38] transition-colors cursor-pointer ${expanded ? 'bg-[#1C1F26]' : 'hover:bg-[#1C1F26]'}`} onClick={() => setExpandedRecordId(r.id)}>
                    <td className="px-4 py-2.5 font-mono text-xs text-[#9CA3AF] whitespace-nowrap">
                      {(() => { try { return new Date(r.timestamp).toLocaleString('en-US', { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }); } catch { return r.timestamp; } })()}
                    </td>
                    <td className="px-4 py-2.5">
                      <span className={`text-[9px] font-bold uppercase px-1.5 py-0.5 rounded ${TYPE_BG[r.artifactType]}`}>
                        {r.artifactType}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-xs text-[#F0F2F5] font-medium max-w-[150px] truncate">
                      {r.extractedField}
                    </td>
                    <td className="px-4 py-2.5 text-xs text-[#9CA3AF] font-mono max-w-[200px] truncate">
                      <span
                        className="cursor-pointer hover:text-[#00E676] transition-colors"
                        onClick={(e) => { e.stopPropagation(); setHighlightedEntity(r.value.substring(0, 40)); }}
                        title="Click to highlight all instances of this value"
                      >
                        {r.value.length > 40 ? r.value.substring(0, 40) + '...' : r.value}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-xs text-[#9CA3AF] max-w-[200px] truncate" title={r.forensicSignificance}>
                      {r.forensicSignificance}
                    </td>
                    <td className="px-4 py-2.5">
                      <span className={`text-[9px] font-bold uppercase px-1.5 py-0.5 rounded ${SEVERITY_BG[r.severity]}`}>
                        {r.severity}
                      </span>
                    </td>
                    <td className="px-4 py-2.5">
                      {r.mitreTags.length > 0 ? (
                        <div className="flex flex-wrap gap-1">
                          {r.mitreTags.map((t) => (
                            <span key={t.code} className="text-[9px] font-mono text-[#00E676] bg-[#00E676]/10 px-1.5 py-0.5 rounded" title={`${t.name} (${Math.round(t.confidence * 100)}%)`}>
                              {t.code}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span className="text-[10px] text-[#6B7280]">—</span>
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-[10px] text-[#6B7280] font-mono max-w-[100px] truncate" title={r.sourceFile}>
                      {r.sourceFile}
                    </td>
                    <td className="px-4 py-2.5">
                      {r.notes.length > 0 && <StickyNote className="w-3 h-3 text-amber-500" />}
                    </td>
                  </tr>,
                ];
                if (expanded) {
                  rows.push(
                    <tr key={`${r.id}-detail`} className="bg-[#111318]">
                      <td colSpan={9} className="px-6 py-4">
                        <div className="space-y-3">
                          <div className="text-xs text-[#9CA3AF] leading-relaxed">{r.forensicSignificance}</div>
                          {r.notes.length > 0 && (
                            <div>
                              <span className="text-[10px] text-[#6B7280] uppercase font-medium block mb-1">Analyst Notes</span>
                              <div className="space-y-1">
                                {r.notes.map((n, i) => (
                                  <div key={i} className="text-xs text-[#E0E2E6] bg-[#1C1F26] px-2.5 py-1.5 rounded border border-[#2A2E38]">{n}</div>
                                ))}
                              </div>
                            </div>
                          )}
                          <div className="flex items-center gap-2 flex-wrap">
                            <input
                              value={mitreInput}
                              onChange={(e) => setMitreInput(e.target.value)}
                              onKeyDown={(e) => { if (e.key === 'Enter') handleAddTag(r.id); }}
                              placeholder="T1234"
                              className="w-24 bg-[#15171C] border border-[#2A2E38] text-[#F0F2F5] text-xs rounded px-2 py-1.5 focus:border-[#00E676] outline-none"
                            />
                            <button onClick={(e) => { e.stopPropagation(); handleAddTag(r.id); }} className="px-2.5 py-1.5 bg-[#232730] border border-[#2A2E38] text-[#9CA3AF] text-xs rounded hover:bg-[#2A2E38] transition-colors flex items-center gap-1">
                              <Tag className="w-3 h-3" /> Tag
                            </button>
                            <input
                              value={noteInput}
                              onChange={(e) => setNoteInput(e.target.value)}
                              onKeyDown={(e) => { if (e.key === 'Enter') handleAddNote(r.id); }}
                              placeholder="Add analyst note..."
                              className="flex-1 min-w-[160px] bg-[#15171C] border border-[#2A2E38] text-[#F0F2F5] text-xs rounded px-2 py-1.5 focus:border-[#00E676] outline-none"
                            />
                            <button onClick={(e) => { e.stopPropagation(); handleAddNote(r.id); }} className="px-2.5 py-1.5 bg-[#232730] border border-[#2A2E38] text-[#9CA3AF] text-xs rounded hover:bg-[#2A2E38] transition-colors">
                              Note
                            </button>
                          </div>
                        </div>
                      </td>
                    </tr>,
                  );
                }
                return rows;
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
