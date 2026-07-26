import { useMemo, useState } from 'react';
import { Search, ArrowUpDown, ChevronDown, ChevronRight, ChevronUp, StickyNote, Tag, X } from 'lucide-react';
import { useForensicStore } from '../store';
import { groupByDate, normalizeMitreCode, lookupMitreName } from '../utils/forensicUtils';
import type { ArtifactType, Severity, ForensicFinding } from '../types';

const TYPE_BG: Record<string, string> = {
  lnk: 'bg-severity-info/10 text-severity-info border border-severity-info/20',
  registry: 'bg-severity-high/10 text-severity-high border border-severity-high/20',
  evtx: 'bg-severity-critical/10 text-severity-critical border border-severity-critical/20',
  prefetch: 'bg-severity-low/10 text-severity-low border border-severity-low/20',
  image: 'bg-purple-500/10 text-purple-400 border border-purple-500/20',
  unknown: 'bg-hover text-text-secondary border border-border-subtle',
};

const SEVERITY_BG: Record<string, string> = {
  critical: 'bg-severity-critical/10 text-severity-critical border border-severity-critical/20',
  high: 'bg-severity-high/10 text-severity-high border border-severity-high/20',
  medium: 'bg-severity-medium/10 text-severity-medium border border-severity-medium/20',
  low: 'bg-severity-low/10 text-severity-low border border-severity-low/20',
  info: 'bg-severity-info/10 text-severity-info border border-severity-info/20',
};

const ARTIFACT_TYPES: { value: ArtifactType | 'all'; label: string }[] = [
  { value: 'all', label: 'All Artifacts' },
  { value: 'evtx', label: 'EVTX Log' },
  { value: 'lnk', label: 'LNK Shortcut' },
  { value: 'registry', label: 'Registry Hive' },
  { value: 'prefetch', label: 'Prefetch' },
  { value: 'image', label: 'Image Payload' },
];

const SEVERITIES: { value: Severity | 'all'; label: string }[] = [
  { value: 'all', label: 'All Severities' },
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
  { value: 'info', label: 'Info' },
];

const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function renderExtractedValue(value: string) {
  if (value.includes('|')) {
    const parts = value.split('|').map((p) => p.trim()).filter(Boolean);
    return (
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 bg-canvas/30 p-5 rounded-2xl border border-border-subtle max-h-[450px] overflow-y-auto font-sans">
        {parts.map((p, idx) => {
          const colonIdx = p.indexOf(':');
          if (colonIdx > 0 && colonIdx < 20 && !p.substring(0, colonIdx).includes('\\')) {
            const key = p.substring(0, colonIdx).trim();
            const val = p.substring(colonIdx + 1).trim();

            const isPathsList = (val.includes('\\') || val.includes('/') || val.includes('.tmp') || val.includes('.etl') || val.includes('.dll') || val.includes('.exe') || val.includes('.xml')) && val.includes(' ');
            
            let formattedVal: React.ReactNode = val;
            if (isPathsList) {
              const items = val.split(/\s+/).filter(Boolean);
              formattedVal = (
                <div className="space-y-1.5 mt-1.5 font-sans">
                  {items.map((item, i) => (
                    <div key={i} className="bg-canvas border border-border-subtle/70 px-2.5 py-1.5 rounded-lg text-[10.5px] font-mono break-all text-text-primary shadow-sm leading-normal">
                      {item}
                    </div>
                  ))}
                </div>
              );
            } else {
              formattedVal = <span className="text-[11.5px] text-text-primary font-mono break-all leading-normal">{val}</span>;
            }

            const isLong = val.length > 40 || isPathsList;
            const colSpan = isLong ? 'sm:col-span-2' : '';

            return (
              <div key={idx} className={`flex flex-col gap-1 border-b border-border-subtle/30 pb-3 last:border-b-0 ${colSpan}`}>
                <span className="text-[9.5px] text-accent font-bold uppercase tracking-wider">{key}</span>
                {formattedVal}
              </div>
            );
          }
          return (
            <div key={idx} className="sm:col-span-2 border-b border-border-subtle/30 pb-3 last:border-b-0">
              <span className="text-[11.5px] text-text-primary font-mono break-all leading-normal">{p}</span>
            </div>
          );
        })}
      </div>
    );
  }

  try {
    if (value.trim().startsWith('{') || value.trim().startsWith('[')) {
      const parsed = JSON.parse(value);
      return (
        <pre className="text-text-primary font-mono text-[11px] bg-canvas/30 p-5 rounded-2xl border border-border-subtle break-all whitespace-pre-wrap max-h-[450px] overflow-y-auto leading-relaxed">
          {JSON.stringify(parsed, null, 2)}
        </pre>
      );
    }
  } catch (e) {
    // ignore
  }

  return (
    <pre className="text-text-primary font-mono text-[11px] bg-canvas/30 p-5 rounded-2xl border border-border-subtle break-all whitespace-pre-wrap max-h-[450px] overflow-y-auto leading-relaxed">
      {value}
    </pre>
  );
}

export function FindingsMatrix() {
  const {
    records, searchQuery, setSearchQuery,
    filterType, setFilterType, filterSeverity, setFilterSeverity,
    sortField, sortDir, setSortField, toggleSortDir,
    highlightedEntity, setHighlightedEntity,
    addNoteToRecord, addMitreTagToRecord,
  } = useForensicStore();

  const [collapsedDates, setCollapsedDates] = useState<Record<string, boolean>>({});
  const [activePopupRecord, setActivePopupRecord] = useState<ForensicFinding | null>(null);
  const [noteInput, setNoteInput] = useState('');
  const [mitreInput, setMitreInput] = useState('');
  const [mitreNameInput, setMitreNameInput] = useState('');
  const [mitreError, setMitreError] = useState('');

  const [startTime, setStartTime] = useState('');
  const [endTime, setEndTime] = useState('');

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

    if (startTime) {
      const s = new Date(startTime).getTime();
      result = result.filter((r) => new Date(r.timestamp).getTime() >= s);
    }

    if (endTime) {
      const e = new Date(endTime).getTime();
      result = result.filter((r) => new Date(r.timestamp).getTime() <= e);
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
  }, [records, searchQuery, filterType, filterSeverity, highlightedEntity, sortField, sortDir, startTime, endTime]);

  // Group filtered records by Date
  const groupedFiltered = useMemo(() => {
    return groupByDate(filtered);
  }, [filtered]);

  const currentModalRecord = useMemo(() => {
    if (!activePopupRecord) return null;
    return records.find((r) => r.id === activePopupRecord.id) || activePopupRecord;
  }, [records, activePopupRecord]);

  const handleAddNote = (findingId: string) => {
    if (!noteInput.trim()) return;
    addNoteToRecord(findingId, noteInput.trim());
    setNoteInput('');
  };

  const handleAddTag = (findingId: string) => {
    setMitreError('');
    if (!mitreInput.trim()) {
      setMitreError('Enter a technique ID (e.g. T1059)');
      return;
    }
    const code = normalizeMitreCode(mitreInput);
    if (!code) {
      setMitreError('Invalid format. Use T1059 or T1059.001');
      return;
    }
    const name = lookupMitreName(code, mitreNameInput);
    addMitreTagToRecord(findingId, code, name, 0.8);
    setMitreInput('');
    setMitreNameInput('');
    setMitreError('');
  };

  const toggleDateCollapse = (date: string) => {
    setCollapsedDates((prev) => ({
      ...prev,
      [date]: prev[date] === false ? true : false,
    }));
  };

  const SortIcon = ({ field }: { field: string }) => {
    if (sortField !== field) return <ArrowUpDown className="w-3.5 h-3.5 text-text-muted animate-pulse" />;
    return sortDir === 'asc' ? <ChevronUp className="w-3.5 h-3.5 text-accent" /> : <ChevronDown className="w-3.5 h-3.5 text-accent" />;
  };

  return (
    <div className="space-y-4 animate-fade-in text-text-primary">
      {/* Forensic Query Console */}
      <div className="bg-surface border border-border-subtle rounded-2xl p-5 shadow-sm space-y-4">
        {/* Row 1: Search & dropdowns & count */}
        <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-border-subtle/50">
          <div className="flex items-center gap-3 flex-1 min-w-[280px]">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-text-muted absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Query forensic indicators..."
                className="w-full bg-canvas border border-border-subtle text-text-primary text-xs rounded-xl pl-10 pr-3 py-2.5 focus:border-accent outline-none"
              />
            </div>
            <select
              value={filterType}
              onChange={(e) => setFilterType(e.target.value as ArtifactType | 'all')}
              className="bg-canvas border border-border-subtle text-text-secondary text-xs rounded-xl px-3 py-2 focus:border-accent outline-none cursor-pointer font-sans"
            >
              {ARTIFACT_TYPES.map((t) => (
                <option key={t.value} value={t.value}>{t.label}</option>
              ))}
            </select>
            <select
              value={filterSeverity}
              onChange={(e) => setFilterSeverity(e.target.value as Severity | 'all')}
              className="bg-canvas border border-border-subtle text-text-secondary text-xs rounded-xl px-3 py-2 focus:border-accent outline-none cursor-pointer font-sans"
            >
              {SEVERITIES.map((s) => (
                <option key={s.value} value={s.value}>{s.label}</option>
              ))}
            </select>
          </div>
          <span className="text-[10px] text-text-muted font-mono whitespace-nowrap bg-canvas border border-border-subtle px-3 py-2.5 rounded-xl">
            {filtered.length} / {records.length} Indicators Listed
          </span>
        </div>

        {/* Row 2: Temporal controls */}
        <div className="flex flex-wrap items-end gap-4 text-xs">
          <div className="flex flex-col gap-1.5">
            <label className="text-[9px] text-text-muted uppercase font-mono tracking-wider">Start Date/Time</label>
            <input
              type="datetime-local"
              value={startTime}
              onChange={(e) => setStartTime(e.target.value)}
              className="bg-canvas border border-border-subtle text-text-primary text-xs rounded-xl px-3 py-1.5 focus:border-accent outline-none font-mono"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <label className="text-[9px] text-text-muted uppercase font-mono tracking-wider">End Date/Time</label>
            <input
              type="datetime-local"
              value={endTime}
              onChange={(e) => setEndTime(e.target.value)}
              className="bg-canvas border border-border-subtle text-text-primary text-xs rounded-xl px-3 py-1.5 focus:border-accent outline-none font-mono"
            />
          </div>
          {(searchQuery || filterType !== 'all' || filterSeverity !== 'all' || startTime || endTime) && (
            <button
              onClick={() => { setSearchQuery(''); setFilterType('all'); setFilterSeverity('all'); setStartTime(''); setEndTime(''); }}
              className="h-8.5 px-4 rounded-xl border border-border-subtle bg-hover text-text-primary text-xs font-bold hover:border-severity-critical transition-colors cursor-pointer"
            >
              Reset Filters
            </button>
          )}
        </div>
      </div>

      {/* Grid Container grouped by Date collapsible panels */}
      {records.length === 0 ? (
        <div className="flex items-center justify-center h-48 text-text-muted text-xs border border-dashed border-border-subtle rounded-2xl bg-surface p-6">
          No forensic findings found. Run evidence intake first.
        </div>
      ) : (
        <div className="space-y-4">
          {Array.from(groupedFiltered.entries()).map(([dateKey, dateRecords]) => {
            const isCollapsed = collapsedDates[dateKey] !== false;
            return (
              <div key={dateKey} className="bg-surface border border-border-subtle rounded-2xl p-4 shadow-sm space-y-2.5">
                {/* Date collapsible header */}
                <div
                  onClick={() => toggleDateCollapse(dateKey)}
                  className="flex items-center gap-2.5 cursor-pointer select-none pb-1.5"
                >
                  {isCollapsed ? (
                    <ChevronRight className="w-4 h-4 text-text-secondary" />
                  ) : (
                    <ChevronDown className="w-4 h-4 text-accent" />
                  )}
                  <span className="text-xs font-mono font-bold text-text-primary">{dateKey}</span>
                  <span className="text-[10px] text-text-muted font-mono bg-canvas border border-border-subtle px-2 py-0.5 rounded">
                    {dateRecords.length} record{dateRecords.length > 1 ? 's' : ''}
                  </span>
                </div>

                {/* Sub-table for date */}
                {!isCollapsed && (
                  <div className="overflow-x-auto pt-1.5 border-t border-border-subtle/50">
                    <table className="w-full text-xs min-w-[900px]">
                      <thead>
                        <tr className="text-text-muted border-b border-border-subtle text-[10px] uppercase font-bold tracking-wider">
                          <th className="px-4 py-2 text-left font-bold cursor-pointer hover:text-text-primary select-none w-28" onClick={() => { setSortField('timestamp'); toggleSortDir(); }}>
                            <span className="flex items-center gap-1">Time <SortIcon field="timestamp" /></span>
                          </th>
                          <th className="px-4 py-2 text-left font-bold cursor-pointer hover:text-text-primary select-none w-24" onClick={() => { setSortField('artifactType'); toggleSortDir(); }}>
                            <span className="flex items-center gap-1">Type <SortIcon field="artifactType" /></span>
                          </th>
                          <th className="px-4 py-2 text-left font-bold cursor-pointer hover:text-text-primary select-none w-44" onClick={() => { setSortField('extractedField'); toggleSortDir(); }}>
                            <span className="flex items-center gap-1">Indicator <SortIcon field="extractedField" /></span>
                          </th>
                          <th className="px-4 py-2 text-left font-bold">Extracted Value</th>
                          <th className="px-4 py-2 text-left font-bold">Diagnostic Context</th>
                          <th className="px-4 py-2 text-left font-bold cursor-pointer hover:text-text-primary select-none w-28" onClick={() => { setSortField('severity'); toggleSortDir(); }}>
                            <span className="flex items-center gap-1">Severity <SortIcon field="severity" /></span>
                          </th>
                          <th className="px-4 py-2 text-left font-bold w-24">MITRE</th>
                          <th className="px-4 py-2 text-left font-bold w-36">Source File</th>
                          <th className="px-4 py-2 w-10"></th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border-subtle/40">
                        {dateRecords.map((r) => (
                          <tr
                            key={r.id}
                            onClick={() => setActivePopupRecord(r)}
                            className="hover:bg-hover/30 transition-colors cursor-pointer"
                          >
                            <td className="px-4 py-2.5 font-mono text-[10px] text-text-secondary whitespace-nowrap">
                              {(() => {
                                try {
                                  return new Date(r.timestamp).toLocaleTimeString('en-US', {
                                    hour12: false,
                                    hour: '2-digit',
                                    minute: '2-digit',
                                    second: '2-digit',
                                  });
                                } catch {
                                  return r.timestamp;
                                }
                              })()}
                            </td>
                            <td className="px-4 py-2.5">
                              <span className={`text-[9px] font-bold uppercase px-2 py-0.5 rounded shrink-0 ${TYPE_BG[r.artifactType]}`}>
                                {r.artifactType}
                              </span>
                            </td>
                            <td className="px-4 py-2.5 text-xs text-text-primary font-semibold max-w-[140px] truncate">
                              {r.extractedField}
                            </td>
                            <td className="px-4 py-2.5 text-xs text-text-secondary font-mono max-w-[180px] truncate">
                              <span
                                className="cursor-pointer hover:text-accent transition-colors"
                                onClick={(e) => { e.stopPropagation(); setHighlightedEntity(r.value); }}
                                title="Click to highlight this value"
                              >
                                {r.value}
                              </span>
                            </td>
                            <td className="px-4 py-2.5 text-xs text-text-secondary max-w-[220px] truncate" title={r.forensicSignificance}>
                              {r.forensicSignificance}
                            </td>
                            <td className="px-4 py-2.5">
                              <span className={`text-[9px] font-bold uppercase px-2 py-0.5 rounded shrink-0 ${SEVERITY_BG[r.severity]}`}>
                                {r.severity}
                              </span>
                            </td>
                            <td className="px-4 py-2.5">
                              {r.mitreTags?.length > 0 ? (
                                <div className="flex flex-wrap gap-1">
                                  {r.mitreTags.map((t) => (
                                    <span key={t.code} className="text-[9px] font-mono text-accent bg-accent/10 border border-accent/20 px-1.5 py-0.5 rounded" title={`${t.name} (Conf: ${Math.round(t.confidence * 100)}%)`}>
                                      {t.code}
                                    </span>
                                  ))}
                                </div>
                              ) : (
                                <span className="text-[10px] text-text-muted">—</span>
                              )}
                            </td>
                            <td className="px-4 py-2.5 text-[10px] text-text-muted font-mono max-w-[120px] truncate" title={r.sourceFile}>
                              {r.sourceFile}
                            </td>
                            <td className="px-4 py-2.5">
                              {r.notes?.length > 0 && <StickyNote className="w-3.5 h-3.5 text-severity-high" />}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* POPUP DETAIL MODAL OVERLAY */}
      {currentModalRecord && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-canvas/75 backdrop-blur-md">
          <div className="bg-surface border border-border-subtle rounded-2xl p-6 max-w-5xl w-full max-h-[90vh] overflow-y-auto shadow-2xl relative animate-fade-in text-xs">
            <button
              onClick={() => setActivePopupRecord(null)}
              className="absolute top-4 right-4 p-1.5 text-text-muted hover:text-text-primary hover:bg-hover rounded-xl transition-colors cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>

            <div className="flex items-center gap-2 mb-4 border-b border-border-subtle pb-3">
              <span className={`text-[9px] font-bold uppercase px-2 py-0.5 rounded ${TYPE_BG[currentModalRecord.artifactType]}`}>
                {currentModalRecord.artifactType}
              </span>
              <span className="text-xs font-bold text-text-primary truncate">Incident Detail Log</span>
            </div>

            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <span className="text-text-muted font-bold uppercase tracking-wider block mb-1">Source Artifact</span>
                  <span className="text-text-primary font-mono bg-canvas px-3 py-1.5 rounded-xl border border-border-subtle block truncate">{currentModalRecord.sourceFile}</span>
                </div>
                <div>
                  <span className="text-text-muted font-bold uppercase tracking-wider block mb-1">ISO Timestamp</span>
                  <span className="text-text-primary font-mono bg-canvas px-3 py-1.5 rounded-xl border border-border-subtle block truncate">{currentModalRecord.timestamp}</span>
                </div>
                <div className="sm:col-span-2">
                  <span className="text-text-muted font-bold uppercase tracking-wider block mb-1">Extracted Value</span>
                  {renderExtractedValue(currentModalRecord.value)}
                </div>
                <div className="sm:col-span-2">
                  <span className="text-text-muted font-bold uppercase tracking-wider block mb-1">Forensic Significance</span>
                  <p className="text-text-secondary text-xs leading-relaxed bg-canvas/30 p-3 rounded-xl border border-border-subtle">{currentModalRecord.forensicSignificance}</p>
                </div>
                
                {currentModalRecord.mitreTags?.length > 0 && (
                  <div className="sm:col-span-2">
                    <span className="text-text-muted font-bold uppercase tracking-wider block mb-2">MITRE ATT&CK Mapping</span>
                    <div className="flex flex-wrap gap-2">
                      {currentModalRecord.mitreTags.map((t) => (
                        <span key={t.code} className="text-[10px] font-mono text-accent bg-accent/10 border border-accent/20 px-2.5 py-1 rounded-xl">
                          {t.code} — {t.name} (Conf: {Math.round(t.confidence * 100)}%)
                        </span>
                      ))}
                    </div>
                  </div>
                )}
                
                {currentModalRecord.notes?.length > 0 && (
                  <div className="sm:col-span-2">
                    <span className="text-text-muted font-bold uppercase tracking-wider block mb-2">Analyst Log Entries</span>
                    <div className="space-y-2">
                      {currentModalRecord.notes.map((n, i) => (
                        <div key={i} className="text-xs text-text-primary bg-canvas px-3 py-2 rounded-xl border border-border-subtle">{n}</div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {/* Popup Note & Tag Forms */}
              <div className="space-y-3 pt-4 border-t border-border-subtle">
                <div className="flex gap-2 items-end flex-wrap">
                  <div className="flex-1 min-w-[200px]">
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-[10px] text-text-muted font-bold uppercase tracking-wider">Analyst Note</span>
                      <span className={`text-[10px] font-mono ${noteInput.length > 450 ? 'text-severity-high' : 'text-text-muted'}`}>{noteInput.length}/500</span>
                    </div>
                    <textarea
                      value={noteInput}
                      onChange={(e) => { if (e.target.value.length <= 500) setNoteInput(e.target.value); }}
                      onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); handleAddNote(currentModalRecord.id); } }}
                      placeholder="Add analyst note to this record..."
                      maxLength={500}
                      rows={2}
                      className="w-full bg-canvas border border-border-subtle text-text-primary text-xs rounded-xl px-3 py-2 focus:border-accent outline-none resize-none"
                    />
                  </div>
                  <button
                    type="button"
                    onClick={() => handleAddNote(currentModalRecord.id)}
                    disabled={!noteInput.trim()}
                    className="px-4 py-2 bg-hover border border-border-subtle text-text-primary text-xs font-bold rounded-xl hover:border-accent transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                  >
                    Add Note
                  </button>
                </div>

                <div className="space-y-1.5">
                  <div className="flex gap-2 items-end flex-wrap">
                    <div>
                      <span className="text-[10px] text-text-muted font-bold uppercase tracking-wider block mb-1">Technique ID</span>
                      <input
                        value={mitreInput}
                        onChange={(e) => { setMitreInput(e.target.value); setMitreError(''); }}
                        onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); handleAddTag(currentModalRecord.id); } }}
                        placeholder="T1059"
                        className={`w-28 bg-canvas border text-text-primary text-xs rounded-xl px-3 py-2 focus:border-accent outline-none font-mono ${mitreError ? 'border-severity-critical' : 'border-border-subtle'}`}
                      />
                    </div>
                    <div className="flex-1 min-w-[160px]">
                      <span className="text-[10px] text-text-muted font-bold uppercase tracking-wider block mb-1">Technique Name</span>
                      <input
                        value={mitreNameInput}
                        onChange={(e) => setMitreNameInput(e.target.value)}
                        onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); handleAddTag(currentModalRecord.id); } }}
                        placeholder="e.g. Command and Scripting Interpreter"
                        className="w-full bg-canvas border border-border-subtle text-text-primary text-xs rounded-xl px-3 py-2 focus:border-accent outline-none"
                      />
                    </div>
                    <button
                      type="button"
                      onClick={() => handleAddTag(currentModalRecord.id)}
                      disabled={!mitreInput.trim()}
                      className="px-4 py-2 bg-accent/15 border border-accent/30 text-accent text-xs font-bold rounded-xl hover:bg-accent/25 transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                    >
                      Map MITRE
                    </button>
                  </div>
                  {mitreError && (
                    <p className="text-[10px] text-severity-critical font-medium">{mitreError}</p>
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
