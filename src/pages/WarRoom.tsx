import { useMemo } from 'react';
import { Shield, Clock, Network, FileText, CheckCircle2, Circle, AlertTriangle, AlertCircle, Compass } from 'lucide-react';
import { useForensicStore } from '../store';

export function WarRoom() {
  const { records, files, caseMetadata, notes } = useForensicStore();

  const stats = useMemo(() => {
    const critical = records.filter((r) => r.severity === 'critical').length;
    const mitreCodes = new Set<string>();
    for (const r of records) {
      for (const t of r.mitreTags) mitreCodes.add(t.code);
    }
    const entityValues = new Set<string>();
    for (const r of records) {
      const parts = r.value.split(/[|\n]/).map((s) => s.trim()).filter(Boolean);
      for (const p of parts) entityValues.add(p);
    }
    return {
      critical,
      mitreTtps: mitreCodes.size,
      entities: entityValues.size,
      noteCount: notes.length + records.reduce((sum, r) => sum + r.notes.length, 0),
      totalRecords: records.length,
      totalFiles: files.length,
    };
  }, [records, files, notes]);

  const hasPersistence = records.some((r) =>
    /run\s*key|scheduled\s*task|windows\s*service|T1547|T1053/i.test(`${r.extractedField} ${r.value} ${r.mitreTags.map((t) => t.code).join(' ')}`)
  );
  const hasTimeline = records.length > 0;
  const hasSystemEvents = records.some((r) => r.artifactType === 'evtx');
  const hasExfil = records.some((r) =>
    /exfil|upload|staging|\\\\.*\\|\bhttp/i.test(`${r.value} ${r.forensicSignificance}`)
  );
  const allMapped = records.length > 0 && records.every((r) => r.mitreTags.length > 0);

  const progressItems = [
    { label: 'Persistence Mechanism Identified', done: hasPersistence },
    { label: 'User Activity Timeline Established', done: hasTimeline },
    { label: 'System Events Analyzed', done: hasSystemEvents },
    { label: 'Exfiltration Vector Confirmed', done: hasExfil },
    { label: 'MITRE ATT&CK Mapping Complete', done: allMapped },
  ];

  return (
    <div className="space-y-6 animate-fade-in text-text-primary">
      {/* Upper Grid: Case & Threat Hub */}
      <div className="grid gap-5 lg:grid-cols-3">
        {/* Case Briefing */}
        <div className="lg:col-span-2 bg-surface border border-border-subtle rounded-2xl p-6 shadow-sm">
          <div className="flex items-center gap-2 mb-4">
            <Shield className="w-5 h-5 text-accent" />
            <h2 className="text-sm font-bold uppercase tracking-wider text-text-primary">Case Briefing</h2>
          </div>
          <h3 className="text-xl font-bold text-text-primary mb-2">{caseMetadata.caseName}</h3>
          
          <div className="flex items-center gap-3 text-xs text-text-secondary font-mono mb-4 flex-wrap">
            <span className="bg-canvas/50 px-2 py-1 rounded border border-border-subtle">ID: {caseMetadata.caseId}</span>
            <span>&middot;</span>
            <span className="bg-canvas/50 px-2 py-1 rounded border border-border-subtle">Analyst: {caseMetadata.examinerName || 'Not assigned'}</span>
            <span>&middot;</span>
            <span className="bg-canvas/50 px-2 py-1 rounded border border-border-subtle">{new Date(caseMetadata.createdAt).toLocaleString()}</span>
          </div>
          
          <p className="text-sm text-text-secondary leading-relaxed bg-canvas/30 rounded-xl p-4 border border-border-subtle">
            {caseMetadata.description}
          </p>
        </div>

        {/* Investigation Checklist */}
        <div className="bg-surface border border-border-subtle rounded-2xl p-6 shadow-sm flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2 mb-4 border-b border-border-subtle pb-3">
              <AlertCircle className="w-5 h-5 text-accent" />
              <h3 className="text-sm font-bold uppercase tracking-wider text-text-primary">Operational Checklist</h3>
            </div>
            
            <div className="space-y-3">
              {progressItems.map((item) => (
                <div key={item.label} className="flex items-center gap-3">
                  {item.done ? (
                    <CheckCircle2 className="w-5 h-5 text-accent shrink-0" />
                  ) : (
                    <Circle className="w-5 h-5 text-text-muted shrink-0" />
                  )}
                  <span className={`text-xs ${item.done ? 'text-text-primary font-semibold' : 'text-text-muted'}`}>
                    {item.label}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="mt-6 pt-4 border-t border-border-subtle text-[11px] text-text-muted font-mono flex justify-between">
            <span>Threat Assessment Status</span>
            <span className="text-accent font-bold uppercase">Active Investigation</span>
          </div>
        </div>
      </div>

      {/* KPI Stats Grid */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          { label: 'Critical Indicators', value: stats.critical, icon: AlertTriangle, color: 'text-severity-critical border-severity-critical/20 bg-severity-critical/5' },
          { label: 'MITRE TTPs', value: stats.mitreTtps, icon: Shield, color: 'text-accent border-accent/20 bg-accent/5' },
          { label: 'Correlated Entities', value: stats.entities, icon: Network, color: 'text-severity-info border-severity-info/20 bg-severity-info/5' },
          { label: 'Total Logs Ingested', value: stats.totalRecords, icon: Compass, color: 'text-severity-high border-severity-high/20 bg-severity-high/5' },
        ].map((card) => (
          <div key={card.label} className={`border rounded-xl p-4 transition-all hover:scale-[1.01] ${card.color}`}>
            <div className="flex items-center justify-between mb-2">
              <span className="text-[10px] font-bold uppercase tracking-wider text-text-secondary">{card.label}</span>
              <card.icon className="w-4 h-4" />
            </div>
            <div className="text-2xl font-bold font-mono">{card.value}</div>
          </div>
        ))}
      </div>
    </div>
  );
}
