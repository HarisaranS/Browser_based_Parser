import { useState, useMemo } from 'react';
import { ChevronDown, ChevronRight, StickyNote, X, Filter, Search } from 'lucide-react';
import { useForensicStore } from '../store';
import { groupByDate, normalizeMitreCode, lookupMitreName } from '../utils/forensicUtils';
import type { ForensicFinding } from '../types';

const TYPE_BORDER: Record<string, string> = {
  lnk: 'border-l-severity-info',
  registry: 'border-l-severity-high',
  evtx: 'border-l-severity-critical',
  prefetch: 'border-l-severity-low',
  image: 'border-l-purple-500',
  unknown: 'border-l-text-muted',
};

const TYPE_BG: Record<string, string> = {
  lnk: 'bg-severity-info/10 text-severity-info border border-severity-info/20',
  registry: 'bg-severity-high/10 text-severity-high border border-severity-high/20',
  evtx: 'bg-severity-critical/10 text-severity-critical border border-severity-critical/20',
  prefetch: 'bg-severity-low/10 text-severity-low border border-severity-low/20',
  image: 'bg-purple-500/10 text-purple-400 border border-purple-500/20',
  unknown: 'bg-hover text-text-secondary border border-border-subtle',
};

function renderExtractedValue(value: string) {
  if (value.includes('|')) {
    const parts = value.split('|').map((p) => p.trim()).filter(Boolean);
    return (
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 bg-canvas/30 p-5 rounded-2xl border border-border-subtle max-h-[450px] overflow-y-auto">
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
                <div className="space-y-1.5 mt-1.5">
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

export function Timeline() {
  const { records, highlightedEntity, setHighlightedEntity, addNoteToRecord, addMitreTagToRecord } = useForensicStore();
  const [collapsedDates, setCollapsedDates] = useState<Record<string, boolean>>({});
  const [activePopupRecord, setActivePopupRecord] = useState<ForensicFinding | null>(null);
  const [noteInput, setNoteInput] = useState('');
  const [mitreInput, setMitreInput] = useState('');
  const [mitreNameInput, setMitreNameInput] = useState('');
  const [mitreError, setMitreError] = useState('');
  
  const [searchQuery, setSearchQuery] = useState('');
  const [startTime, setStartTime] = useState('');
  const [endTime, setEndTime] = useState('');

  const filteredRecords = useMemo(() => {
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
    if (startTime) {
      result = result.filter((r) => new Date(r.timestamp).getTime() >= new Date(startTime).getTime());
    }
    if (endTime) {
      result = result.filter((r) => new Date(r.timestamp).getTime() <= new Date(endTime).getTime());
    }
    return result;
  }, [records, searchQuery, startTime, endTime]);

  const grouped = useMemo(() => groupByDate(filteredRecords), [filteredRecords]);

  // Read latest record detail directly from store (ensures added notes/tags reflect instantly in popup)
  const currentModalRecord = useMemo(() => {
    if (!activePopupRecord) return null;
    return records.find((r) => r.id === activePopupRecord.id) || activePopupRecord;
  }, [records, activePopupRecord]);

  const isHighlighted = (r: ForensicFinding) => {
    if (!highlightedEntity) return false;
    return r.value.includes(highlightedEntity) || r.extractedField.includes(highlightedEntity) || r.sourceFile.includes(highlightedEntity);
  };

  const handleEntityClick = (value: string) => {
    setHighlightedEntity(highlightedEntity === value ? null : value);
  };

  const toggleDateCollapse = (date: string) => {
    setCollapsedDates((prev) => ({
      ...prev,
      [date]: prev[date] === false ? true : false,
    }));
  };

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

  if (records.length === 0) {
    return (
      <div className="flex items-center justify-center h-48 text-text-muted text-xs font-medium border border-dashed border-border-subtle rounded-2xl bg-surface p-6">
        No records to display. Process logs in the Evidence Intake page first.
      </div>
    );
  }

  return (
    <div className="space-y-6 animate-fade-in text-text-primary">
      {/* Forensic Query Console */}
      <div className="bg-surface border border-border-subtle rounded-2xl p-5 shadow-sm space-y-4">
        {/* Row 1: Search and Info Badge */}
        <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-border-subtle/50">
          <div className="flex items-center gap-2.5 flex-1 min-w-[280px]">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-text-muted absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search chronological timeline (field, value, significance...)"
                className="w-full bg-canvas border border-border-subtle text-text-primary text-xs rounded-xl pl-10 pr-3 py-2.5 focus:border-accent outline-none"
              />
            </div>
          </div>
          <span className="text-[10px] font-mono text-text-muted bg-canvas border border-border-subtle px-3 py-2.5 rounded-xl whitespace-nowrap">
            {filteredRecords.length} matched / {records.length} total events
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
          {(searchQuery || startTime || endTime) && (
            <button
              onClick={() => { setSearchQuery(''); setStartTime(''); setEndTime(''); }}
              className="h-8.5 px-4 rounded-xl border border-border-subtle bg-hover text-text-primary text-xs font-bold hover:border-severity-critical transition-colors cursor-pointer"
            >
              Reset Filters
            </button>
          )}
        </div>
      </div>

      <div className="space-y-4">
        {Array.from(grouped.entries()).map(([dateKey, dateRecords]) => {
          const isCollapsed = collapsedDates[dateKey] !== false;
          return (
            <div key={dateKey} className="space-y-2.5 bg-surface border border-border-subtle rounded-2xl p-4 shadow-sm">
              {/* Collapsible Date Header */}
              <div
                onClick={() => toggleDateCollapse(dateKey)}
                className="flex items-center justify-between cursor-pointer select-none pb-1"
              >
                <div className="flex items-center gap-2.5">
                  {isCollapsed ? (
                    <ChevronRight className="w-4 h-4 text-text-secondary" />
                  ) : (
                    <ChevronDown className="w-4 h-4 text-accent" />
                  )}
                  <span className="text-xs font-mono font-bold text-text-primary">{dateKey}</span>
                  <span className="text-[10px] text-text-muted font-mono bg-canvas border border-border-subtle px-2 py-0.5 rounded">
                    {dateRecords.length} event{dateRecords.length > 1 ? 's' : ''}
                  </span>
                </div>
              </div>

              {/* Event rows under date */}
              {!isCollapsed && (
                <div className="pt-2 border-t border-border-subtle/50 space-y-2">
                  {dateRecords.map((r) => {
                    const highlighted = isHighlighted(r);
                    const timeStr = (() => {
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
                    })();

                    return (
                      <div
                        key={r.id}
                        onClick={() => setActivePopupRecord(r)}
                        className={`flex items-center gap-3 px-3 py-2.5 rounded-xl cursor-pointer border-l-4 transition-all duration-200 ${
                          TYPE_BORDER[r.artifactType]
                        } ${
                          highlighted
                            ? 'bg-accent/5 border border-accent/20'
                            : 'hover:bg-hover bg-canvas/30 border border-border-subtle'
                        }`}
                        style={highlighted ? { borderLeftColor: 'var(--accent)' } : undefined}
                      >
                        <span className="text-[10px] font-mono text-text-muted w-16 shrink-0">{timeStr}</span>
                        
                        <span className={`text-[9px] font-bold uppercase px-2 py-0.5 rounded shrink-0 ${TYPE_BG[r.artifactType]}`}>
                          {r.artifactType}
                        </span>
                        
                        <span className="text-xs text-text-primary font-semibold truncate flex-1 min-w-0">
                          {r.extractedField}
                        </span>
                        
                        <span
                          className="text-xs text-text-secondary font-mono truncate max-w-[280px] hover:text-accent transition-colors shrink-0"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleEntityClick(r.value);
                          }}
                          title="Click to highlight all instances"
                        >
                          {r.value.length > 40 ? r.value.substring(0, 40) + '...' : r.value}
                        </span>
                        
                        <span className={`text-[9px] font-bold uppercase px-2 py-0.5 rounded shrink-0 ${
                          r.severity === 'critical' ? 'bg-severity-critical/10 text-severity-critical border border-severity-critical/20' :
                          r.severity === 'high' ? 'bg-severity-high/10 text-severity-high border border-severity-high/20' :
                          r.severity === 'medium' ? 'bg-severity-medium/10 text-severity-medium border border-severity-medium/20' :
                          r.severity === 'low' ? 'bg-severity-low/10 text-severity-low border border-severity-low/20' :
                          'bg-severity-info/10 text-severity-info border border-severity-info/20'
                        }`}>
                          {r.severity}
                        </span>
                        
                        {r.mitreTags.length > 0 && (
                          <span className="text-[9px] font-mono text-accent bg-accent/10 px-2 py-0.5 rounded border border-accent/20 shrink-0">
                            {r.mitreTags[0].code}
                          </span>
                        )}
                        
                        {r.notes.length > 0 && <StickyNote className="w-3.5 h-3.5 text-severity-high shrink-0" />}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Highlight panel */}
      {highlightedEntity && (
        <div className="fixed bottom-5 right-5 bg-surface border border-accent/20 rounded-2xl px-4 py-3 flex items-center gap-3 z-40 shadow-lg animate-slide-up">
          <span className="text-xs text-text-secondary font-semibold">Active Filter:</span>
          <span className="text-xs text-accent font-mono font-bold bg-accent/10 px-2 py-0.5 rounded border border-accent/20">{highlightedEntity}</span>
          <button onClick={() => setHighlightedEntity(null)} className="p-1 text-text-muted hover:text-text-primary transition-colors cursor-pointer">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* POPUP DETAIL MODAL OVERLAY */}
      {currentModalRecord && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-canvas/75 backdrop-blur-md">
          <div className="bg-surface border border-border-subtle rounded-2xl p-6 max-w-5xl w-full max-h-[90vh] overflow-y-auto shadow-2xl relative animate-fade-in">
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

            <div className="space-y-4 text-xs">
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
