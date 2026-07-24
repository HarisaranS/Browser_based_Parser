import { useMemo, useState } from 'react';
import { Network, ExternalLink, Search } from 'lucide-react';
import { useForensicStore } from '../store';
import { extractEntities } from '../utils/forensicUtils';
import type { ForensicFinding } from '../types';

const ENTITY_COLORS: Record<string, string> = {
  ip: 'border-sky-500 bg-sky-500/10 text-sky-400',
  process: 'border-amber-500 bg-amber-500/10 text-amber-400',
  filepath: 'border-emerald-500 bg-emerald-500/10 text-emerald-400',
  hostname: 'border-purple-500 bg-purple-500/10 text-purple-400',
  user: 'border-rose-500 bg-rose-500/10 text-rose-400',
  hash: 'border-[#9CA3AF] bg-[#232730] text-[#9CA3AF]',
};

export function EntityCorrelation() {
  const { records, setHighlightedEntity, highlightedEntity, setExpandedRecordId, setPage } = useForensicStore();
  const [searchFilter, setSearchFilter] = useState('');

  const entities = useMemo(() => extractEntities(records), [records]);

  const sortedEntities = useMemo(() => {
    const arr = Array.from(entities.entries()).map(([key, val]) => ({ key, ...val }));
    if (searchFilter) {
      const q = searchFilter.toLowerCase();
      return arr.filter((e) => e.value.toLowerCase().includes(q) || e.type.toLowerCase().includes(q));
    }
    return arr.sort((a, b) => b.count - a.count);
  }, [entities, searchFilter]);

  const typeCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const [, e] of entities) {
      counts[e.type] = (counts[e.type] || 0) + 1;
    }
    return counts;
  }, [entities]);

  const maxCount = sortedEntities.length > 0 ? sortedEntities[0].count : 1;

  const handleEntityClick = (value: string) => {
    setHighlightedEntity(highlightedEntity === value ? null : value);
    if (records.length > 0) {
      setPage('timeline');
    }
  };

  return (
    <div className="space-y-5">
      {/* Type summary */}
      <div className="grid grid-cols-5 gap-3">
        {Object.entries(typeCounts).map(([type, count]) => (
          <div key={type} className="bg-[#15171C] border border-[#2A2E38] rounded p-3">
            <div className="text-[10px] text-[#6B7280] uppercase tracking-wider mb-1">{type}s</div>
            <div className={`text-xl font-mono font-medium ${ENTITY_COLORS[type]?.split(' ').pop() || 'text-[#9CA3AF]'}`}>{count}</div>
          </div>
        ))}
      </div>

      {records.length === 0 ? (
        <div className="flex items-center justify-center h-40 text-[#6B7280] text-sm">
          No records to extract entities from.
        </div>
      ) : (
        <div className="grid grid-cols-2 gap-5">
          {/* Entity list */}
          <div className="bg-[#15171C] border border-[#2A2E38] rounded overflow-hidden">
            <div className="px-4 py-3 border-b border-[#2A2E38] flex items-center gap-3">
              <Network className="w-4 h-4 text-[#00E676] shrink-0" />
              <span className="text-sm font-medium text-[#F0F2F5]">Extracted Entities</span>
              <span className="text-[10px] text-[#6B7280] font-mono ml-auto">{sortedEntities.length}</span>
            </div>

            <div className="px-4 py-2 border-b border-[#2A2E38]">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-[#6B7280] absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  value={searchFilter}
                  onChange={(e) => setSearchFilter(e.target.value)}
                  placeholder="Filter entities..."
                  className="w-full bg-[#0B0C0E] border border-[#2A2E38] text-[#F0F2F5] text-xs rounded pl-8 pr-3 py-1.5 focus:border-[#00E676] focus:ring-0 outline-none"
                />
              </div>
            </div>

            <div className="max-h-[500px] overflow-auto divide-y divide-[#2A2E38]">
              {sortedEntities.map(({ key, type, value, count }) => (
                <div
                  key={key}
                  onClick={() => handleEntityClick(value)}
                  className={`flex items-center gap-3 px-4 py-2.5 cursor-pointer transition-colors ${
                    highlightedEntity === value ? 'bg-[#00E676]/5' : 'hover:bg-[#1C1F26]'
                  }`}
                >
                  <div className="w-1.5 h-1.5 rounded-full shrink-0" style={{ backgroundColor: type === 'ip' ? '#38bdf8' : type === 'process' ? '#fbbf24' : type === 'filepath' ? '#34d399' : type === 'hostname' ? '#a78bfa' : type === 'user' ? '#f87171' : '#9ca3af' }} />
                  <span className={`text-xs font-mono truncate flex-1 ${highlightedEntity === value ? 'text-[#00E676]' : 'text-[#F0F2F5]'}`}>{value}</span>
                  <span className="text-[9px] text-[#6B7280] font-mono">{count}</span>
                </div>
              ))}
              {sortedEntities.length === 0 && (
                <div className="px-4 py-8 text-center text-xs text-[#6B7280]">No entities found</div>
              )}
            </div>
          </div>

          {/* Correlation graph - ASCII-style node graph */}
          <div className="bg-[#15171C] border border-[#2A2E38] rounded overflow-hidden">
            <div className="px-4 py-3 border-b border-[#2A2E38]">
              <span className="text-sm font-medium text-[#F0F2F5]">Entity Relationships</span>
            </div>
            <div className="p-4 max-h-[540px] overflow-auto font-mono text-xs text-[#9CA3AF] leading-relaxed">
              {highlightedEntity ? (
                <div>
                  <div className="text-[#00E676] font-medium mb-3 text-sm">{highlightedEntity}</div>
                  <div className="space-y-2 pl-4 border-l border-[#2A2E38]">
                    {records
                      .filter((r) => r.value.includes(highlightedEntity) || r.extractedField.includes(highlightedEntity))
                      .slice(0, 20)
                      .map((r) => (
                        <div key={r.id} className="flex items-start gap-2">
                          <span className="text-[#6B7280] shrink-0">├─</span>
                          <div>
                            <span className="text-[#F0F2F5]">{r.extractedField}</span>
                            <span className="text-[#6B7280] mx-1">→</span>
                            <span className="text-[#9CA3AF]">{r.value.length > 60 ? r.value.substring(0, 60) + '...' : r.value}</span>
                            <div className="text-[#6B7280] text-[10px]">{r.sourceFile} · {r.severity}</div>
                          </div>
                        </div>
                      ))}
                  </div>
                </div>
              ) : (
                <div className="text-center py-12 text-[#6B7280] text-xs">
                  Click an entity to view its correlations
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
