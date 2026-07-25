import { ShieldAlert, BookOpen } from 'lucide-react';
import scenario from '../data/scenario.json';

interface ScenarioBriefingProps {
  collapsed?: boolean;
}

export default function ScenarioBriefing({ collapsed = false }: ScenarioBriefingProps) {
  const s = scenario as {
    caseId: string;
    title: string;
    classification: string;
    summary: string;
    objectives: string[];
    artifacts: { lnk: string; evtx: string };
    note: string;
  };

  if (collapsed) {
    return (
      <div className="flex items-center gap-2 rounded-lg border border-edge bg-panel px-3 py-2">
        <ShieldAlert className="h-4 w-4 text-accent" />
        <span className="text-xs font-semibold text-slate-200">{s.caseId}</span>
        <span className="text-xs text-slate-400">· {s.title}</span>
      </div>
    );
  }

  return (
    <div className="rounded-lg border border-edge bg-panel p-4">
      <div className="mb-2 flex items-center gap-2">
        <ShieldAlert className="h-5 w-5 text-accent" />
        <div>
          <h2 className="text-sm font-bold text-slate-100">Scenario Briefing</h2>
          <p className="text-[11px] text-slate-500">
            {s.caseId} · {s.classification}
          </p>
        </div>
      </div>
      <h3 className="mb-1 text-sm font-semibold text-accent">{s.title}</h3>
      <p className="mb-3 text-xs leading-relaxed text-slate-300">{s.summary}</p>

      <div className="mb-3">
        <div className="mb-1 flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wide text-slate-400">
          <BookOpen className="h-3 w-3" /> Investigation Objectives
        </div>
        <ul className="list-disc space-y-1 pl-5 text-xs text-slate-400">
          {s.objectives.map((o, i) => (
            <li key={i}>{o}</li>
          ))}
        </ul>
      </div>

      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        <div className="rounded border border-edge bg-ink/60 p-2">
          <div className="text-[10px] font-bold uppercase text-sky-300">LNK artifacts</div>
          <p className="text-xs text-slate-400">{s.artifacts.lnk}</p>
        </div>
        <div className="rounded border border-edge bg-ink/60 p-2">
          <div className="text-[10px] font-bold uppercase text-violet-300">EVTX artifacts</div>
          <p className="text-xs text-slate-400">{s.artifacts.evtx}</p>
        </div>
      </div>
      <p className="mt-2 text-[10px] italic text-slate-600">{s.note}</p>
    </div>
  );
}
