import { useState, useMemo } from 'react';
import { ChevronDown, ChevronRight, StickyNote, Tag, X } from 'lucide-react';
import { useForensicStore } from '../store';
import { groupByHour } from '../utils/forensicUtils';
import type { ForensicFinding } from '../types';

const TYPE_BORDER: Record<string, string> = {
  lnk: 'border-l-sky-500',
  registry: 'border-l-amber-500',
  evtx: 'border-l-rose-500',
  prefetch: 'border-l-emerald-500',
  image: 'border-l-purple-500',
  unknown: 'border-l-[#6B7280]',
};

const TYPE_BG: Record<string, string> = {
  lnk: 'bg-sky-500/10 text-sky-400',
  registry: 'bg-amber-500/10 text-amber-400',
  evtx: 'bg-rose-500/10 text-rose-400',
  prefetch: 'bg-emerald-500/10 text-emerald-400',
  image: 'bg-purple-500/10 text-purple-400',
  unknown: 'bg-[#232730] text-[#9CA3AF]',
};

export function Timeline() {
  const { records, highlightedEntity, setHighlightedEntity, addNoteToRecord, addMitreTagToRecord } = useForensicStore();
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [noteInput, setNoteInput] = useState('');
  const [mitreInput, setMitreInput] = useState('');

  const grouped = useMemo(() => groupByHour(records), [records]);

  const isHighlighted = (r: ForensicFinding) => {
    if (!highlightedEntity) return false;
    return r.value.includes(highlightedEntity) || r.extractedField.includes(highlightedEntity) || r.sourceFile.includes(highlightedEntity);
  };

  const handleEntityClick = (value: string) => {
    setHighlightedEntity(highlightedEntity === value ? null : value);
  };

  const handleAddNote = (findingId: string) => {
    if (!noteInput.trim()) return;
    addNoteToRecord(findingId, noteInput.trim());
    setNoteInput('');
  };

  const handleAddTag = (findingId: string) => {
    if (!mitreInput.trim()) return;
    const code = mitreInput.trim().toUpperCase();
    if (!/^T\d{4}(\.\d{3})?$/.test(code)) {
      setMitreInput('');
      return;
    }
    addMitreTagToRecord(findingId, code, code, 0.8);
    setMitreInput('');
  };

  if (records.length === 0) {
    return (
      <div className="flex items-center justify-center h-full text-[#6B7280] text-sm">
        No records to display. Ingest artifacts first.
      </div>
    );
  }

  return (
    <div className="space-y-0">
      {Array.from(grouped.entries()).map(([hourKey, hourRecords]) => (
        <div key={hourKey} className="mb-6">
          <div className="flex items-center gap-3 mb-3">
            <div className="text-xs font-mono font-medium text-[#9CA3AF] bg-[#1C1F26] px-2.5 py-1 rounded border border-[#2A2E38]">
              {hourKey}
            </div>
            <div className="flex-1 h-px bg-[#2A2E38]" />
            <span className="text-[10px] text-[#6B7280] font-mono">{hourRecords.length} events</span>
          </div>

          <div className="ml-4 border-l border-[#2A2E38] pl-4 space-y-1">
            {hourRecords.map((r) => {
              const expanded = expandedId === r.id;
              const highlighted = isHighlighted(r);
              const timeStr = (() => {
                try { return new Date(r.timestamp).toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' }); } catch { return r.timestamp; }
              })();

              return (
                <div key={r.id}>
                  <div
                    onClick={() => setExpandedId(expanded ? null : r.id)}
                    className={`flex items-center gap-3 px-3 py-2 rounded cursor-pointer border-l-[3px] transition-colors ${
                      TYPE_BORDER[r.artifactType]
                    } ${highlighted ? 'bg-[#00E676]/5 border border-[#00E676]/30' : 'hover:bg-[#1C1F26] bg-transparent border-r border-t border-b border-[#2A2E38] border-l-0'}`}
                    style={highlighted ? { borderLeftColor: '#00E676' } : undefined}
                  >
                    <span className="text-[11px] font-mono text-[#6B7280] w-16 shrink-0">{timeStr}</span>
                    <span className={`text-[9px] font-bold uppercase px-1.5 py-0.5 rounded ${TYPE_BG[r.artifactType]}`}>
                      {r.artifactType}
                    </span>
                    <span className="text-xs text-[#9CA3AF] truncate flex-1 min-w-0">
                      {r.extractedField}
                    </span>
                    <span
                      className="text-xs text-[#F0F2F5] font-mono truncate max-w-[300px] cursor-pointer hover:text-[#00E676]"
                      onClick={(e) => { e.stopPropagation(); handleEntityClick(r.value.substring(0, 40)); }}
                      title="Click to highlight all instances"
                    >
                      {r.value.length > 50 ? r.value.substring(0, 50) + '...' : r.value}
                    </span>
                    <span className={`text-[9px] font-bold uppercase px-1.5 py-0.5 rounded ${
                      r.severity === 'critical' ? 'bg-rose-500/15 text-rose-400' :
                      r.severity === 'high' ? 'bg-amber-500/15 text-amber-400' :
                      r.severity === 'medium' ? 'bg-yellow-500/15 text-yellow-400' :
                      r.severity === 'low' ? 'bg-emerald-500/15 text-emerald-400' :
                      'bg-sky-500/15 text-sky-400'
                    }`}>
                      {r.severity}
                    </span>
                    {r.mitreTags.length > 0 && (
                      <span className="text-[9px] font-mono text-[#00E676] bg-[#00E676]/10 px-1.5 py-0.5 rounded">
                        {r.mitreTags[0].code}
                      </span>
                    )}
                    {r.notes.length > 0 && <StickyNote className="w-3 h-3 text-amber-500 shrink-0" />}
                    {expanded ? <ChevronDown className="w-3.5 h-3.5 text-[#6B7280] shrink-0" /> : <ChevronRight className="w-3.5 h-3.5 text-[#6B7280] shrink-0" />}
                  </div>

                  {expanded && (
                    <div className="ml-8 mb-2 bg-[#15171C] border border-[#2A2E38] rounded p-4 space-y-3">
                      <div className="grid grid-cols-2 gap-3 text-xs">
                        <div>
                          <span className="text-[#6B7280] block mb-0.5">Source</span>
                          <span className="text-[#F0F2F5] font-mono">{r.sourceFile}</span>
                        </div>
                        <div>
                          <span className="text-[#6B7280] block mb-0.5">Timestamp</span>
                          <span className="text-[#F0F2F5] font-mono">{r.timestamp}</span>
                        </div>
                        <div className="col-span-2">
                          <span className="text-[#6B7280] block mb-0.5">Value</span>
                          <span className="text-[#F0F2F5] font-mono text-xs break-all">{r.value}</span>
                        </div>
                        <div className="col-span-2">
                          <span className="text-[#6B7280] block mb-0.5">Forensic Significance</span>
                          <span className="text-[#9CA3AF] text-xs leading-relaxed">{r.forensicSignificance}</span>
                        </div>
                        {r.mitreTags.length > 0 && (
                          <div className="col-span-2">
                            <span className="text-[#6B7280] block mb-0.5">MITRE ATT&CK</span>
                            <div className="flex flex-wrap gap-1.5">
                              {r.mitreTags.map((t) => (
                                <span key={t.code} className="text-[9px] font-mono text-[#00E676] bg-[#00E676]/10 border border-[#00E676]/20 px-1.5 py-0.5 rounded">
                                  {t.code} — {t.name} ({Math.round(t.confidence * 100)}%)
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
                        {r.notes.length > 0 && (
                          <div className="col-span-2">
                            <span className="text-[#6B7280] block mb-0.5">Analyst Notes</span>
                            <div className="space-y-1">
                              {r.notes.map((n, i) => (
                                <div key={i} className="text-xs text-[#9CA3AF] bg-[#0B0C0E] rounded p-2 border border-[#2A2E38]">{n}</div>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>

                      <div className="flex gap-2 pt-2 border-t border-[#2A2E38]">
                        <input
                          value={noteInput}
                          onChange={(e) => setNoteInput(e.target.value)}
                          onKeyDown={(e) => { if (e.key === 'Enter') handleAddNote(r.id); }}
                          placeholder="Add analyst note..."
                          className="flex-1 bg-[#0B0C0E] border border-[#2A2E38] text-[#F0F2F5] text-xs rounded px-2.5 py-1.5 focus:border-[#00E676] focus:ring-0 outline-none"
                        />
                        <button onClick={() => handleAddNote(r.id)} className="px-3 py-1.5 bg-[#232730] border border-[#2A2E38] text-[#9CA3AF] text-xs rounded hover:bg-[#2A2E38] transition-colors">
                          Note
                        </button>
                        <input
                          value={mitreInput}
                          onChange={(e) => setMitreInput(e.target.value)}
                          onKeyDown={(e) => { if (e.key === 'Enter') handleAddTag(r.id); }}
                          placeholder="T1234"
                          className="w-24 bg-[#0B0C0E] border border-[#2A2E38] text-[#F0F2F5] text-xs rounded px-2.5 py-1.5 focus:border-[#00E676] focus:ring-0 outline-none font-mono"
                        />
                        <button onClick={() => handleAddTag(r.id)} className="px-3 py-1.5 bg-[#232730] border border-[#2A2E38] text-[#9CA3AF] text-xs rounded hover:bg-[#2A2E38] transition-colors">
                          <Tag className="w-3 h-3" />
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      ))}

      {highlightedEntity && (
        <div className="fixed bottom-5 right-5 bg-[#15171C] border border-[#00E676]/30 rounded p-3 flex items-center gap-3 z-50">
          <span className="text-xs text-[#9CA3AF]">Highlighting:</span>
          <span className="text-xs text-[#00E676] font-mono font-medium">{highlightedEntity}</span>
          <button onClick={() => setHighlightedEntity(null)} className="p-1 text-[#6B7280] hover:text-[#F0F2F5]">
            <X className="w-3 h-3" />
          </button>
        </div>
      )}
    </div>
  );
}
