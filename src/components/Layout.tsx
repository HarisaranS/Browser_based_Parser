import { Shield, LayoutDashboard, Upload, Clock, Table2, Network, Download, AlertTriangle } from 'lucide-react';
import { useForensicStore } from '../store';
import { BlackPearlLogo } from './BlackPearlLogo';
import type { Page } from '../types';

const NAV_ITEMS: { page: Page; label: string; icon: typeof Shield }[] = [
  { page: 'war-room', label: 'War Room', icon: LayoutDashboard },
  { page: 'ingestion', label: 'Secure Ingestion', icon: Upload },
  { page: 'timeline', label: 'Timeline', icon: Clock },
  { page: 'findings', label: 'Findings Matrix', icon: Table2 },
  { page: 'correlation', label: 'Entity Correlation', icon: Network },
  { page: 'export', label: 'Evidence Export', icon: Download },
];

export function Layout({ children }: { children: React.ReactNode }) {
  const { page, setPage, records, files, totalBytesIngested, isParsing, parsingProgress } = useForensicStore();

  return (
    <div className="h-screen w-screen flex bg-[#0B0C0E] text-[#F0F2F5] overflow-hidden font-sans">
      {/* Sidebar */}
      <aside className="w-56 shrink-0 bg-[#15171C] border-r border-[#2A2E38] flex flex-col">
        <div className="p-4 border-b border-[#2A2E38] flex items-center gap-3">
          <BlackPearlLogo className="w-8 h-8 shrink-0" />
          <div>
            <div className="text-sm font-medium text-[#F0F2F5] leading-tight">PWNDORA</div>
            <div className="text-[10px] text-[#6B7280] font-mono tracking-wider uppercase">Insight</div>
          </div>
        </div>

        <nav className="flex-1 p-2 space-y-0.5">
          {NAV_ITEMS.map(({ page: p, label, icon: Icon }) => {
            const active = page === p;
            return (
              <button
                key={p}
                onClick={() => setPage(p)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded text-sm transition-colors ${
                  active
                    ? 'bg-[#00E676]/10 text-[#00E676] font-medium'
                    : 'text-[#9CA3AF] hover:bg-[#1C1F26] hover:text-[#F0F2F5]'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-3 border-t border-[#2A2E38] space-y-2">
          <div className="text-[10px] text-[#6B7280] font-mono uppercase tracking-wider">Session Stats</div>
          <div className="grid grid-cols-2 gap-2 text-xs">
            <div>
              <div className="text-[#F0F2F5] font-mono font-medium">{files.length}</div>
              <div className="text-[#6B7280]">Files</div>
            </div>
            <div>
              <div className="text-[#F0F2F5] font-mono font-medium">{records.length}</div>
              <div className="text-[#6B7280]">Records</div>
            </div>
          </div>
        </div>
      </aside>

      {/* Main area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top bar */}
        <header className="h-11 shrink-0 bg-[#15171C] border-b border-[#2A2E38] flex items-center justify-between px-5">
          <div className="flex items-center gap-4">
            {isParsing && (
              <div className="flex items-center gap-2 text-xs text-[#9CA3AF]">
                <div className="w-2 h-2 rounded-full bg-[#00E676] animate-pulse" />
                <span className="font-mono">{parsingProgress || 'Processing...'}</span>
              </div>
            )}
          </div>
          <div className="flex items-center gap-3">
            <div className="flex items-center gap-2 px-3 py-1 rounded bg-[#0B0C0E] border border-[#2A2E38]">
              <Shield className="w-3.5 h-3.5 text-emerald-500" />
              <span className="text-xs text-emerald-500 font-medium whitespace-nowrap">
                ZERO-EXFILTRATION ACTIVE
              </span>
              <span className="text-[10px] text-[#6B7280] font-mono">
                (0 Bytes Uploaded)
              </span>
            </div>
            {totalBytesIngested > 0 && (
              <div className="text-[10px] text-[#6B7280] font-mono">
                {files.length} files &middot; {(totalBytesIngested / 1048576).toFixed(1)} MB
              </div>
            )}
          </div>
        </header>

        {/* Content */}
        <main className="flex-1 overflow-auto p-5">
          {children}
        </main>
      </div>
    </div>
  );
}
