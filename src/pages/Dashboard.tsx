import { useMemo, useState } from 'react';
import { AlertTriangle, Activity, BrainCircuit, FileText, Network, Shield, Sparkles, TrendingUp, Edit2, Check, X } from 'lucide-react';
import { useForensicStore } from '../store';

export function Dashboard() {
  const { records, files, caseMetadata, notes, updateCaseMeta } = useForensicStore();

  const [isEditingMeta, setIsEditingMeta] = useState(false);
  const [caseName, setCaseName] = useState(caseMetadata.caseName);
  const [caseId, setCaseId] = useState(caseMetadata.caseId);
  const [examinerName, setExaminerName] = useState(caseMetadata.examinerName);
  const [description, setDescription] = useState(caseMetadata.description);

  const startEditing = () => {
    setCaseName(caseMetadata.caseName);
    setCaseId(caseMetadata.caseId);
    setExaminerName(caseMetadata.examinerName);
    setDescription(caseMetadata.description);
    setIsEditingMeta(true);
  };

  const saveMeta = () => {
    updateCaseMeta({
      caseName: caseName.trim() || 'Operation Blackpearl',
      caseId: caseId.trim() || 'PWN-2026-084',
      examinerName: examinerName.trim(),
      description: description.trim() || 'No description provided.',
    });
    setIsEditingMeta(false);
  };

  const stats = useMemo(() => {
    const critical = records.filter((r) => r.severity === 'critical').length;
    const high = records.filter((r) => r.severity === 'high').length;
    const medium = records.filter((r) => r.severity === 'medium').length;
    const lowInfo = records.filter((r) => r.severity === 'low' || r.severity === 'info').length;
    
    const mitreCodes = new Set<string>();
    for (const r of records) {
      for (const tag of r.mitreTags) mitreCodes.add(tag.code);
    }
    const entityValues = new Set<string>();
    for (const r of records) {
      for (const part of r.value.split(/[|\n]/).map((s) => s.trim()).filter(Boolean)) {
        entityValues.add(part);
      }
    }
    const latest = [...records].sort((a, b) => b.timestamp.localeCompare(a.timestamp)).slice(0, 4);

    return {
      critical,
      high,
      medium,
      lowInfo,
      mitreTtps: mitreCodes.size,
      entities: entityValues.size,
      noteCount: notes.length + records.reduce((sum, r) => sum + r.notes.length, 0),
      totalRecords: records.length,
      totalFiles: files.length,
      latest,
    };
  }, [records, files, notes]);

  const pulseItems = [
    { label: 'Persistence identified', done: records.some((r) => /run\s*key|scheduled\s*task|windows\s*service|T1547|T1053/i.test(`${r.extractedField} ${r.value}`)) },
    { label: 'Timeline reconstructed', done: records.length > 0 },
    { label: 'Entity graph available', done: stats.entities > 0 },
    { label: 'MITRE coverage mapped', done: stats.mitreTtps > 0 },
  ];

  // SVG Chart Calculations
  const chartData = useMemo(() => {
    const total = stats.totalRecords || 1;
    const critPct = (stats.critical / total) * 100;
    const highPct = (stats.high / total) * 100;
    const medPct = (stats.medium / total) * 100;
    const lowPct = (stats.lowInfo / total) * 100;
    return { critPct, highPct, medPct, lowPct };
  }, [stats]);

  return (
    <div className="space-y-6 animate-fade-in text-text-primary">
      {/* Welcome Banner */}
      <section className="relative rounded-2xl border border-border-subtle bg-surface p-6 shadow-md overflow-hidden">
        <div className="absolute top-0 right-0 w-64 h-64 bg-accent/5 rounded-full filter blur-3xl pointer-events-none" />
        <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between relative z-10">
          <div className="max-w-2xl flex-1">
            <div className="mb-3 inline-flex items-center gap-2 rounded-full border border-accent/20 bg-accent/10 px-3 py-1 text-[10px] font-semibold uppercase tracking-wider text-accent">
              <Sparkles className="h-3 w-3" />
              Forensic Operations Command Deck
            </div>
            
            {isEditingMeta ? (
              <div className="space-y-3 mt-2 max-w-xl">
                <div className="flex gap-3">
                  <div className="flex-1">
                    <label className="text-[9px] text-text-muted uppercase font-mono tracking-wider">Operation / Case Name</label>
                    <input
                      value={caseName}
                      onChange={(e) => setCaseName(e.target.value)}
                      className="w-full bg-canvas border border-border-subtle text-text-primary text-xs rounded-xl px-3 py-1.5 focus:border-accent outline-none font-sans"
                    />
                  </div>
                  <div className="w-1/3">
                    <label className="text-[9px] text-text-muted uppercase font-mono tracking-wider">Case ID</label>
                    <input
                      value={caseId}
                      onChange={(e) => setCaseId(e.target.value)}
                      className="w-full bg-canvas border border-border-subtle text-text-primary text-xs rounded-xl px-3 py-1.5 focus:border-accent outline-none font-sans"
                    />
                  </div>
                </div>
                <div>
                  <label className="text-[9px] text-text-muted uppercase font-mono tracking-wider">Lead Forensic Examiner</label>
                  <input
                    value={examinerName}
                    onChange={(e) => setExaminerName(e.target.value)}
                    className="w-full bg-canvas border border-border-subtle text-text-primary text-xs rounded-xl px-3 py-1.5 focus:border-accent outline-none font-sans"
                  />
                </div>
                <div>
                  <label className="text-[9px] text-text-muted uppercase font-mono tracking-wider">Scope / Description</label>
                  <textarea
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    rows={2}
                    className="w-full bg-canvas border border-border-subtle text-text-primary text-xs rounded-xl px-3 py-1.5 focus:border-accent outline-none font-sans"
                  />
                </div>
                <div className="flex gap-2 pt-1">
                  <button
                    onClick={saveMeta}
                    className="flex items-center gap-1.5 px-3 py-1.5 bg-accent text-canvas text-xs font-bold rounded-xl hover:bg-accent-hover transition-colors cursor-pointer"
                  >
                    <Check className="h-3.5 w-3.5" /> Save Details
                  </button>
                  <button
                    onClick={() => setIsEditingMeta(false)}
                    className="flex items-center gap-1.5 px-3 py-1.5 bg-hover border border-border-subtle text-text-primary text-xs font-bold rounded-xl hover:border-accent transition-colors cursor-pointer"
                  >
                    <X className="h-3.5 w-3.5" /> Cancel
                  </button>
                </div>
              </div>
            ) : (
              <>
                <div className="flex items-center gap-2.5">
                  <h2 className="text-2xl font-bold tracking-tight text-text-primary">{caseMetadata.caseName}</h2>
                  <button
                    onClick={startEditing}
                    className="p-1 rounded-lg border border-border-subtle hover:bg-hover text-text-secondary hover:text-text-primary transition-colors cursor-pointer"
                    title="Modify Case Metadata"
                  >
                    <Edit2 className="h-3 w-3" />
                  </button>
                </div>
                <p className="mt-2 text-sm leading-relaxed text-text-secondary">{caseMetadata.description}</p>
                
                <div className="mt-5 flex flex-wrap gap-2 text-xs font-mono">
                  <span className="rounded-lg border border-border-subtle bg-canvas/60 px-3 py-1 text-text-secondary">Case ID: {caseMetadata.caseId}</span>
                  <span className="rounded-lg border border-border-subtle bg-canvas/60 px-3 py-1 text-text-secondary">Analyst: {caseMetadata.examinerName || 'Pending Assignment'}</span>
                  <span className="rounded-lg border border-border-subtle bg-canvas/60 px-3 py-1 text-text-secondary">Initiated: {new Date(caseMetadata.createdAt).toLocaleDateString()}</span>
                </div>
              </>
            )}
          </div>

          <div className="rounded-xl border border-border-subtle bg-canvas/50 p-4 text-xs min-w-[240px]">
            <div className="mb-3 flex items-center gap-2 text-text-primary font-semibold border-b border-border-subtle pb-2">
              <Shield className="h-4 w-4 text-accent" />
              Incident Readiness Checklist
            </div>
            <div className="space-y-2">
              {pulseItems.map((item) => (
                <div key={item.label} className="flex items-center gap-2">
                  <div className={`h-2 w-2 rounded-full ${item.done ? 'bg-accent shadow-[0_0_8px_var(--accent)]' : 'bg-text-muted'}`} />
                  <span className={item.done ? 'text-text-primary font-medium' : 'text-text-muted'}>{item.label}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* KPI Counters */}
      <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {[
          { label: 'Critical Severity', value: stats.critical, icon: AlertTriangle, tone: 'text-severity-critical border-severity-critical/20 bg-severity-critical/5' },
          { label: 'High Severity', value: stats.high, icon: TrendingUp, tone: 'text-severity-high border-severity-high/20 bg-severity-high/5' },
          { label: 'MITRE ATT&CK TTPs', value: stats.mitreTtps, icon: BrainCircuit, tone: 'text-accent border-accent/20 bg-accent/5' },
          { label: 'Evidence Ingested', value: stats.totalFiles, icon: FileText, tone: 'text-severity-info border-severity-info/20 bg-severity-info/5' },
        ].map((card) => {
          const Icon = card.icon;
          return (
            <div key={card.label} className={`rounded-xl border p-4 transition-all duration-300 hover:scale-[1.01] ${card.tone}`}>
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-bold uppercase tracking-wider text-text-secondary">{card.label}</span>
                <Icon className="h-4 w-4" />
              </div>
              <div className="mt-3 text-3xl font-bold font-mono">{card.value}</div>
            </div>
          );
        })}
      </section>

      {/* Charts and Feeds */}
      <section className="grid gap-5 xl:grid-cols-3">
        {/* Severity Distribution Chart */}
        <div className="rounded-xl border border-border-subtle bg-surface p-5 flex flex-col justify-between">
          <div className="mb-4 flex items-center justify-between border-b border-border-subtle pb-3">
            <h3 className="text-sm font-semibold flex items-center gap-2">
              <Activity className="h-4 w-4 text-accent" />
              Indicator Severity Breakdown
            </h3>
          </div>
          {stats.totalRecords === 0 ? (
            <div className="flex-1 flex items-center justify-center text-xs text-text-muted py-10">No data available</div>
          ) : (
            <div className="space-y-4">
              <div className="flex h-4 w-full rounded-full overflow-hidden bg-canvas">
                <div style={{ width: `${chartData.critPct}%` }} className="bg-severity-critical" title={`Critical: ${stats.critical}`} />
                <div style={{ width: `${chartData.highPct}%` }} className="bg-severity-high" title={`High: ${stats.high}`} />
                <div style={{ width: `${chartData.medPct}%` }} className="bg-severity-medium" title={`Medium: ${stats.medium}`} />
                <div style={{ width: `${chartData.lowPct}%` }} className="bg-severity-info" title={`Low/Info: ${stats.lowInfo}`} />
              </div>
              
              <div className="grid grid-cols-2 gap-2 text-xs font-mono">
                <div className="flex items-center gap-1.5">
                  <div className="h-2 w-2 rounded-full bg-severity-critical" />
                  <span className="text-text-secondary">Critical ({stats.critical})</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <div className="h-2 w-2 rounded-full bg-severity-high" />
                  <span className="text-text-secondary">High ({stats.high})</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <div className="h-2 w-2 rounded-full bg-severity-medium" />
                  <span className="text-text-secondary">Medium ({stats.medium})</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <div className="h-2 w-2 rounded-full bg-severity-info" />
                  <span className="text-text-secondary">Low/Info ({stats.lowInfo})</span>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Recent Operations Activity Feed */}
        <div className="rounded-xl border border-border-subtle bg-surface p-5 xl:col-span-2">
          <div className="mb-4 flex items-center justify-between border-b border-border-subtle pb-3">
            <h3 className="text-sm font-semibold flex items-center gap-2">
              <Network className="h-4 w-4 text-accent" />
              Latest Intel Activity
            </h3>
            <span className="text-[10px] font-mono text-text-muted">Real-time Feed</span>
          </div>

          <div className="space-y-3 max-h-[220px] overflow-y-auto pr-1">
            {stats.latest.length === 0 ? (
              <div className="rounded-lg border border-dashed border-border-subtle p-6 text-center text-xs text-text-muted">
                No active findings. Process forensic logs in the Evidence Intake page to populate the system.
              </div>
            ) : (
              stats.latest.map((record) => (
                <div key={record.id} className="rounded-lg border border-border-subtle bg-canvas/30 p-3 hover:bg-canvas/50 transition-colors flex items-center justify-between gap-4">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 mb-1">
                      <span className="text-xs font-semibold text-text-primary truncate">{record.extractedField}</span>
                      <span className="text-[9px] font-mono text-text-muted truncate">({record.sourceFile})</span>
                    </div>
                    <div className="text-xs font-mono text-text-secondary truncate">{record.value}</div>
                  </div>
                  
                  <div className="flex items-center gap-2 shrink-0">
                    {record.mitreTags.length > 0 && (
                      <span className="text-[9px] font-mono text-accent bg-accent/10 px-2 py-0.5 rounded border border-accent/20">
                        {record.mitreTags[0].code}
                      </span>
                    )}
                    <span className={`rounded-full px-2 py-0.5 text-[9px] font-bold uppercase tracking-wider ${
                      record.severity === 'critical' ? 'bg-severity-critical/10 text-severity-critical border border-severity-critical/20' :
                      record.severity === 'high' ? 'bg-severity-high/10 text-severity-high border border-severity-high/20' :
                      'bg-hover text-text-secondary border border-border-subtle'
                    }`}>
                      {record.severity}
                    </span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
