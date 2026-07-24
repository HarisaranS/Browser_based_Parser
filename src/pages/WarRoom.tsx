import { useMemo } from 'react';
import { Shield, Clock, Network, FileText, CheckCircle2, Circle, AlertTriangle } from 'lucide-react';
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
    <div className="space-y-5">
      <div className="grid grid-cols-3 gap-4">
        {/* Case Briefing */}
        <div className="col-span-2 bg-[#15171C] border border-[#2A2E38] rounded p-5">
          <div className="flex items-center gap-2 mb-3">
            <Shield className="w-4 h-4 text-[#00E676]" />
            <h2 className="text-base font-medium text-[#F0F2F5]">Case Briefing</h2>
          </div>
          <h3 className="text-lg font-medium text-[#F0F2F5] mb-2">{caseMetadata.caseName}</h3>
          <div className="flex items-center gap-4 text-xs text-[#9CA3AF] font-mono mb-3">
            <span>Case ID: {caseMetadata.caseId}</span>
            <span>&middot;</span>
            <span>Examiner: {caseMetadata.examinerName || 'Not assigned'}</span>
            <span>&middot;</span>
            <span>{new Date(caseMetadata.createdAt).toLocaleDateString()}</span>
          </div>
          <p className="text-sm text-[#9CA3AF] leading-relaxed">{caseMetadata.description}</p>
        </div>

        {/* System Health */}
        <div className="bg-[#15171C] border border-[#2A2E38] rounded p-5">
          <div className="flex items-center gap-2 mb-4">
            <AlertTriangle className="w-4 h-4 text-amber-500" />
            <h3 className="text-sm font-medium text-[#F0F2F5]">Investigation Progress</h3>
          </div>
          <div className="space-y-2.5">
            {progressItems.map((item) => (
              <div key={item.label} className="flex items-center gap-2.5">
                {item.done ? (
                  <CheckCircle2 className="w-4 h-4 text-[#00E676] shrink-0" />
                ) : (
                  <Circle className="w-4 h-4 text-[#6B7280] shrink-0" />
                )}
                <span className={`text-xs ${item.done ? 'text-[#F0F2F5]' : 'text-[#6B7280]'}`}>
                  {item.label}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Stats cards */}
      <div className="grid grid-cols-4 gap-4">
        {[
          { label: 'Critical Findings', value: stats.critical, icon: AlertTriangle, color: 'text-rose-500' },
          { label: 'MITRE TTPs', value: stats.mitreTtps, icon: Shield, color: 'text-[#00E676]' },
          { label: 'Entities Correlated', value: stats.entities, icon: Network, color: 'text-sky-500' },
          { label: 'Analyst Notes', value: stats.noteCount, icon: FileText, color: 'text-amber-500' },
        ].map((card) => (
          <div key={card.label} className="bg-[#15171C] border border-[#2A2E38] rounded p-4">
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs text-[#6B7280] uppercase tracking-wider">{card.label}</span>
              <card.icon className={`w-4 h-4 ${card.color}`} />
            </div>
            <div className={`text-2xl font-mono font-medium ${card.color}`}>{card.value}</div>
          </div>
        ))}
      </div>
    </div>
  );
}
