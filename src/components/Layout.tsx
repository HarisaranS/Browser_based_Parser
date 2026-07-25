import { useState } from 'react';
import { Shield, LayoutDashboard, Upload, Clock, Table2, Network, Download, Compass, NotebookPen, ScanSearch, Sun, Moon, ChevronLeft, Menu } from 'lucide-react';
import { useForensicStore } from '../store';
import { BlackPearlLogo } from './BlackPearlLogo';
import type { Page } from '../types';

const NAV_ITEMS: { page: Page; label: string; icon: typeof Shield }[] = [
  { page: 'dashboard', label: 'Dashboard', icon: Compass },
  { page: 'war-room', label: 'Case Overview', icon: LayoutDashboard },
  { page: 'ingestion', label: 'Evidence Intake', icon: Upload },
  { page: 'timeline', label: 'Timeline', icon: Clock },
  { page: 'findings', label: 'Findings Matrix', icon: Table2 },
  { page: 'stego', label: 'Steganography', icon: ScanSearch },
  { page: 'correlation', label: 'Entity Correlation', icon: Network },
  { page: 'workspace', label: 'Analyst Workspace', icon: NotebookPen },
  { page: 'export', label: 'Evidence Export', icon: Download },
];

export function Layout({ children }: { children: React.ReactNode }) {
  const { page, setPage, records, files, totalBytesIngested, isParsing, parsingProgress, theme, toggleTheme } = useForensicStore();
  const [sidebarOpen, setSidebarOpen] = useState(true);

  return (
    <div className="h-full w-full flex bg-canvas text-text-primary overflow-hidden font-sans">
      <aside className={`flex shrink-0 flex-col border-r border-border-subtle bg-sidebar transition-all duration-300 ease-in-out ${sidebarOpen ? 'w-64' : 'w-16'}`}>
        <div className="border-b border-border-subtle p-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-3 overflow-hidden">
              <BlackPearlLogo className="h-9 w-9 shrink-0" />
              {sidebarOpen && (
                <div className="animate-fade-in whitespace-nowrap">
                  <div className="text-sm font-semibold tracking-wide text-text-primary">PWNDORA</div>
                  <div className="text-[10px] uppercase tracking-[0.25em] text-text-muted">Forensic Hub</div>
                </div>
              )}
            </div>
            {sidebarOpen && (
              <button
                onClick={() => setSidebarOpen(false)}
                className="p-1 rounded-lg hover:bg-hover text-text-secondary hover:text-text-primary transition-colors cursor-pointer"
                title="Collapse Sidebar"
              >
                <ChevronLeft className="h-4 w-4" />
              </button>
            )}
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-2 overflow-y-auto">
          {NAV_ITEMS.map(({ page: p, label, icon: Icon }) => {
            const active = page === p;
            return (
              <button
                key={p}
                onClick={() => setPage(p)}
                className={`flex items-center gap-3 rounded-xl py-2.5 text-xs font-medium transition-all duration-200 cursor-pointer ${
                  sidebarOpen ? 'px-3 w-full justify-start' : 'px-0 w-10 h-10 justify-center mx-auto'
                } ${
                  active
                    ? 'bg-accent/10 text-accent shadow-[inset_0_0_0_1px_rgba(0,245,155,0.15)] font-semibold'
                    : 'text-text-secondary hover:bg-hover hover:text-text-primary'
                }`}
                title={!sidebarOpen ? label : undefined}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {sidebarOpen && <span className="animate-fade-in whitespace-nowrap">{label}</span>}
              </button>
            );
          })}
        </nav>

        {sidebarOpen && (
          <div className="border-t border-border-subtle p-3 animate-fade-in">
            <div className="rounded-2xl border border-border-subtle bg-canvas/40 p-3">
              <div className="text-[9px] uppercase tracking-[0.25em] text-text-muted">Telemetry Summary</div>
              <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
                <div>
                  <div className="font-mono text-text-primary font-bold">{files.length}</div>
                  <div className="text-[10px] text-text-muted uppercase">Files Ingested</div>
                </div>
                <div>
                  <div className="font-mono text-text-primary font-bold">{records.length}</div>
                  <div className="text-[10px] text-text-muted uppercase">Indicators</div>
                </div>
              </div>
            </div>
          </div>
        )}
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center justify-between border-b border-border-subtle bg-surface/90 px-5">
          <div className="flex items-center gap-4">
            {!sidebarOpen && (
              <button
                onClick={() => setSidebarOpen(true)}
                className="p-1.5 rounded-lg border border-border-subtle hover:bg-hover text-text-secondary hover:text-text-primary transition-colors cursor-pointer mr-2 animate-fade-in"
                title="Expand Sidebar"
              >
                <Menu className="h-4 w-4" />
              </button>
            )}
            
            {isParsing && (
              <div className="flex items-center gap-2 rounded-full border border-border-subtle bg-canvas/70 px-3 py-1 text-xs text-text-secondary animate-pulse">
                <div className="h-2 w-2 rounded-full bg-accent" />
                <span className="font-mono">{parsingProgress || 'Processing...'}</span>
              </div>
            )}
          </div>
          <div className="flex items-center gap-4">
            <button
              onClick={toggleTheme}
              className="p-2 rounded-lg border border-border-subtle hover:bg-hover text-text-secondary hover:text-text-primary transition-colors cursor-pointer"
              title={theme === 'dark' ? 'Toggle Light Mode' : 'Toggle Dark Mode'}
            >
              {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
            
            {totalBytesIngested > 0 && (
              <div className="text-[11px] font-mono text-text-muted">
                {(totalBytesIngested / 1048576).toFixed(2)} MB
              </div>
            )}
          </div>
        </header>

        <main className="flex-1 overflow-auto p-5 bg-transparent">
          {children}
        </main>
      </div>
    </div>
  );
}
