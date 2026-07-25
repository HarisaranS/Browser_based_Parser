import { useMemo, useState } from 'react';
import { BookOpen, Flag, NotebookPen, PlusCircle, StickyNote, Tag, Search, Trash2, X, Clock, FileText } from 'lucide-react';
import { useForensicStore } from '../store';
import { normalizeMitreCode, lookupMitreName } from '../utils/forensicUtils';
import type { ForensicFinding } from '../types';

export function AnalystWorkspace() {
  const {
    records,
    notes,
    addNote,
    deleteNote,
    addNoteToRecord,
    addMitreTagToRecord,
    updateRecord,
    caseMetadata,
  } = useForensicStore();

  const [triageSearch, setTriageSearch] = useState('');
  const [selectedRecordId, setSelectedRecordId] = useState<string | null>(null);
  const [globalNoteInput, setGlobalNoteInput] = useState('');
  const [recordNoteInput, setRecordNoteInput] = useState('');
  const [mitreInput, setMitreInput] = useState('');
  const [mitreNameInput, setMitreNameInput] = useState('');

  // Filter and sort all records for the triage queue
  const filteredTriage = useMemo(() => {
    let result = [...records];
    if (triageSearch) {
      const q = triageSearch.toLowerCase();
      result = result.filter(
        (r) =>
          r.extractedField.toLowerCase().includes(q) ||
          r.value.toLowerCase().includes(q) ||
          r.artifactType.toLowerCase().includes(q)
      );
    }
    // Sort: Critical -> High -> Medium -> Low -> Info
    const weight = (severity: string) => ({ critical: 0, high: 1, medium: 2, low: 3, info: 4 }[severity] ?? 4);
    return result.sort((a, b) => weight(a.severity) - weight(b.severity));
  }, [records, triageSearch]);

  const selectedRecord = useMemo(() => {
    if (selectedRecordId) {
      return records.find((r) => r.id === selectedRecordId) || null;
    }
    return filteredTriage[0] || null;
  }, [records, selectedRecordId, filteredTriage]);

  const handleAddGlobalNote = () => {
    if (!globalNoteInput.trim()) return;
    addNote({
      id: `${Date.now()}`,
      content: globalNoteInput.trim(),
      mitreTag: 'TBD',
      analyst: 'Lead Analyst',
      timestamp: new Date().toISOString(),
      severity: 'medium',
    });
    setGlobalNoteInput('');
  };

  const handleAddRecordNote = () => {
    if (!selectedRecord || !recordNoteInput.trim()) return;
    addNoteToRecord(selectedRecord.id, recordNoteInput.trim());
    setRecordNoteInput('');
  };

  const handleAddMitreTag = () => {
    if (!selectedRecord || !mitreInput.trim()) return;
    const code = normalizeMitreCode(mitreInput);
    if (!code) {
      alert('Invalid MITRE ATT&CK technique code format. Use format: T1059 or T1059.001');
      return;
    }
    const name = lookupMitreName(code, mitreNameInput);
    addMitreTagToRecord(selectedRecord.id, code, name, 0.85);
    setMitreInput('');
    setMitreNameInput('');
  };

  const handleRemoveMitreTag = (code: string) => {
    if (!selectedRecord) return;
    const updatedTags = selectedRecord.mitreTags.filter((t) => t.code !== code);
    updateRecord(selectedRecord.id, { mitreTags: updatedTags });
  };

  return (
    <div className="space-y-6 animate-fade-in text-text-primary">
      {/* Overview Dashboard Header */}
      <section className="relative rounded-2xl border border-border-subtle bg-surface p-6 overflow-hidden">
        <div className="absolute top-0 right-0 w-64 h-64 bg-accent/5 rounded-full filter blur-3xl pointer-events-none" />
        <div className="flex flex-wrap items-start justify-between gap-4 relative z-10">
          <div>
            <div className="mb-3 inline-flex items-center gap-2 rounded-full border border-accent/20 bg-accent/10 px-3 py-1 text-[10px] font-semibold uppercase tracking-wider text-accent font-mono">
              <NotebookPen className="h-3.5 w-3.5" />
              Triage Workspace
            </div>
            <h2 className="text-xl font-bold tracking-tight text-text-primary">Analyst Workspace & Rules Compiler</h2>
            <p className="mt-1.5 text-xs text-text-secondary max-w-xl">
              Triage active forensic triggers, attach findings notes, manage threat classifications, and generate hunting rules directly.
            </p>
          </div>
          <div className="rounded-xl border border-border-subtle bg-canvas/60 px-4 py-2 text-xs text-text-secondary font-mono">
            <span>{filteredTriage.length} Active Items in Triage Queue</span>
          </div>
        </div>
      </section>

      {/* Main workspace layout grid */}
      <section className="grid gap-5 xl:grid-cols-3">
        
        {/* Left Column: Triage Queue Selector */}
        <div className="space-y-4 xl:col-span-1">
          <div className="rounded-2xl border border-border-subtle bg-surface p-4 shadow-sm flex flex-col h-[680px]">
            <div className="flex items-center gap-2 mb-3 border-b border-border-subtle pb-3 shrink-0">
              <Flag className="h-4.5 w-4.5 text-accent" />
              <h3 className="text-sm font-bold uppercase tracking-wider">Triage Queue</h3>
            </div>

            {/* In-Queue Search */}
            <div className="relative mb-3 shrink-0">
              <Search className="w-3.5 h-3.5 text-text-muted absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                value={triageSearch}
                onChange={(e) => setTriageSearch(e.target.value)}
                placeholder="Search triage items..."
                className="w-full bg-canvas border border-border-subtle text-text-primary text-xs rounded-xl pl-9 pr-3 py-2 focus:border-accent outline-none"
              />
            </div>

            {/* List container */}
            <div className="flex-1 overflow-y-auto space-y-2 pr-1">
              {filteredTriage.length === 0 ? (
                <div className="rounded-xl border border-dashed border-border-subtle p-6 text-center text-xs text-text-muted">
                  No records matching criteria.
                </div>
              ) : (
                filteredTriage.map((record) => {
                  const isActive = selectedRecord?.id === record.id;
                  return (
                    <div
                      key={record.id}
                      onClick={() => setSelectedRecordId(record.id)}
                      className={`rounded-xl border p-3 transition-all cursor-pointer hover:bg-hover/35 ${
                        isActive ? 'border-accent bg-accent/5' : 'border-border-subtle bg-canvas/30'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-3 mb-1">
                        <span className="text-xs font-bold text-text-primary truncate max-w-[150px]">{record.extractedField}</span>
                        <span className={`rounded-full px-2 py-0.5 text-[8px] font-mono font-bold uppercase tracking-wider shrink-0 ${
                          record.severity === 'critical' ? 'bg-severity-critical/10 text-severity-critical border border-severity-critical/20' :
                          record.severity === 'high' ? 'bg-severity-high/10 text-severity-high border border-severity-high/20' :
                          record.severity === 'medium' ? 'bg-severity-medium/10 text-severity-medium border border-severity-medium/20' :
                          'bg-hover text-text-secondary border border-border-subtle'
                        }`}>
                          {record.severity}
                        </span>
                      </div>
                      <div className="text-[10px] font-mono text-text-secondary truncate mb-1">{record.value}</div>
                      <div className="flex items-center justify-between text-[9px] text-text-muted mt-1.5 pt-1.5 border-t border-border-subtle/50">
                        <span className="capitalize">{record.artifactType} Log</span>
                        <div className="flex gap-2">
                          {record.notes.length > 0 && (
                            <span className="flex items-center gap-1 font-mono text-text-muted">
                              <StickyNote className="w-2.5 h-2.5" /> {record.notes.length}
                            </span>
                          )}
                          {record.mitreTags.length > 0 && (
                            <span className="flex items-center gap-1 font-mono text-accent">
                              <Tag className="w-2.5 h-2.5 text-accent" /> {record.mitreTags.length}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>

        {/* Center Column: Active Record Editor & Rules Compiler */}
        <div className="space-y-4 xl:col-span-2">
          {selectedRecord ? (
            <div className="space-y-4">
              
              {/* Active Record Information Block */}
              <div className="rounded-2xl border border-border-subtle bg-surface p-5 shadow-sm space-y-4">
                <div className="flex items-start justify-between border-b border-border-subtle pb-3.5">
                  <div>
                    <span className="text-[10px] text-text-muted uppercase font-mono tracking-wider">Active Workspace Indicator</span>
                    <h3 className="text-sm font-bold text-text-primary mt-0.5">{selectedRecord.extractedField}</h3>
                  </div>
                  <span className={`rounded-full px-2.5 py-1 text-xs font-mono font-bold uppercase tracking-wider ${
                    selectedRecord.severity === 'critical' ? 'bg-severity-critical/10 text-severity-critical border border-severity-critical/20' :
                    selectedRecord.severity === 'high' ? 'bg-severity-high/10 text-severity-high border border-severity-high/20' :
                    selectedRecord.severity === 'medium' ? 'bg-severity-medium/10 text-severity-medium border border-severity-medium/20' :
                    'bg-hover text-text-secondary border border-border-subtle'
                  }`}>
                    {selectedRecord.severity}
                  </span>
                </div>

                {/* Technical properties */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                  <div>
                    <span className="text-[10px] text-text-muted uppercase font-mono">Forensic Value</span>
                    <div className="mt-1 font-mono bg-canvas border border-border-subtle px-3 py-2 rounded-xl text-text-primary select-all break-all leading-relaxed">
                      {selectedRecord.value}
                    </div>
                  </div>
                  <div>
                    <span className="text-[10px] text-text-muted uppercase font-mono">Source Metadata</span>
                    <div className="mt-1 space-y-1.5">
                      <div className="flex items-center gap-2 text-text-secondary font-mono text-[11px]">
                        <Clock className="w-3.5 h-3.5 text-text-muted shrink-0" />
                        <span>Timestamp: {selectedRecord.timestamp}</span>
                      </div>
                      <div className="flex items-center gap-2 text-text-secondary font-mono text-[11px]">
                        <FileText className="w-3.5 h-3.5 text-text-muted shrink-0" />
                        <span className="truncate">File: {selectedRecord.sourceFile}</span>
                      </div>
                    </div>
                  </div>
                </div>

                {/* MITRE Tag Manager */}
                <div className="border-t border-border-subtle pt-4 space-y-3">
                  <span className="text-[10px] text-text-muted uppercase font-mono tracking-wider block">MITRE ATT&CK Mapping</span>
                  
                  {/* Current Tags */}
                  <div className="flex flex-wrap gap-2">
                    {selectedRecord.mitreTags.map((tag) => (
                      <span
                        key={tag.code}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-accent/25 bg-accent/5 px-2.5 py-1 text-xs font-mono font-semibold text-accent"
                      >
                        <Tag className="w-3 h-3 text-accent" />
                        <span>{tag.code}</span>
                        <button
                          onClick={() => handleRemoveMitreTag(tag.code)}
                          className="hover:text-text-primary p-0.5 rounded transition-colors cursor-pointer"
                          title="Remove Tag"
                        >
                          <X className="w-3 h-3" />
                        </button>
                      </span>
                    ))}
                    {selectedRecord.mitreTags.length === 0 && (
                      <span className="text-xs text-text-muted italic">No MITRE techniques mapped yet.</span>
                    )}
                  </div>

                  {/* Add Tag Row */}
                  <div className="flex gap-2 items-end flex-wrap">
                    <div>
                      <span className="text-[10px] text-text-muted font-bold uppercase tracking-wider block mb-1">Technique ID</span>
                      <input
                        value={mitreInput}
                        onChange={(e) => setMitreInput(e.target.value)}
                        placeholder="T1059"
                        className="w-28 bg-canvas border border-border-subtle text-text-primary text-xs rounded-xl px-3 py-1.5 focus:border-accent outline-none font-mono"
                      />
                    </div>
                    <div className="flex-1 min-w-[140px]">
                      <span className="text-[10px] text-text-muted font-bold uppercase tracking-wider block mb-1">Technique Name</span>
                      <input
                        value={mitreNameInput}
                        onChange={(e) => setMitreNameInput(e.target.value)}
                        placeholder="e.g. Command and Scripting Interpreter"
                        className="w-full bg-canvas border border-border-subtle text-text-primary text-xs rounded-xl px-3 py-1.5 focus:border-accent outline-none"
                      />
                    </div>
                    <button
                      onClick={handleAddMitreTag}
                      disabled={!mitreInput.trim()}
                      className="bg-hover border border-border-subtle text-text-primary text-xs rounded-xl px-4 py-1.5 hover:border-accent transition-colors font-bold cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                    >
                      Add Tag
                    </button>
                  </div>
                </div>
              </div>

              {/* Record Specific Actionable Notes */}
              <div className="rounded-2xl border border-border-subtle bg-surface p-5 shadow-sm space-y-3">
                <div className="flex items-center gap-2 border-b border-border-subtle pb-2">
                  <StickyNote className="w-4 h-4 text-accent" />
                  <span className="text-xs font-bold uppercase tracking-wider text-text-primary">Record Triage Notes ({selectedRecord.notes.length})</span>
                </div>

                <div className="space-y-2 max-h-[140px] overflow-y-auto pr-1">
                  {selectedRecord.notes.map((note, index) => (
                    <div key={index} className="rounded-xl border border-border-subtle bg-canvas/30 p-2.5 text-xs text-text-secondary leading-relaxed">
                      {note}
                    </div>
                  ))}
                  {selectedRecord.notes.length === 0 && (
                    <div className="text-xs text-text-muted italic">No specific notes attached to this record yet. Use the log input below to add one.</div>
                  )}
                </div>

                <div className="flex gap-2 items-end">
                  <div className="flex-1">
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-[10px] text-text-muted font-bold uppercase tracking-wider">Note</span>
                      <span className={`text-[10px] font-mono ${recordNoteInput.length > 450 ? 'text-severity-high' : 'text-text-muted'}`}>{recordNoteInput.length}/500</span>
                    </div>
                    <textarea
                      value={recordNoteInput}
                      onChange={(e) => { if (e.target.value.length <= 500) setRecordNoteInput(e.target.value); }}
                      onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); handleAddRecordNote(); } }}
                      placeholder="Append observation for this specific record..."
                      maxLength={500}
                      rows={2}
                      className="w-full bg-canvas border border-border-subtle text-text-primary text-xs rounded-xl px-3 py-2 focus:border-accent outline-none resize-none"
                    />
                  </div>
                  <button
                    onClick={handleAddRecordNote}
                    disabled={!recordNoteInput.trim()}
                    className="bg-accent/15 border border-accent/25 text-accent text-xs font-bold rounded-xl px-4 py-2 hover:bg-accent/25 transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                  >
                    Add Note
                  </button>
                </div>
              </div>
            </div>
          ) : (
            <div className="rounded-2xl border border-border-subtle bg-surface p-12 text-center text-text-muted text-xs">
              Select a queue item on the left to start triage.
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
