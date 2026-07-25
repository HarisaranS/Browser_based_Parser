import { useMemo, useState, useEffect, useRef } from 'react';
import { Network, Search, ZoomIn, ZoomOut, RotateCcw, Maximize2, Minimize2 } from 'lucide-react';
import * as d3 from 'd3';
import { useForensicStore } from '../store';
import { extractEntities } from '../utils/forensicUtils';

const ENTITY_COLORS: Record<string, string> = {
  ip: 'stroke-sky-500 fill-sky-500/10 text-sky-400',
  process: 'stroke-amber-500 fill-amber-500/10 text-amber-400',
  filepath: 'stroke-emerald-500 fill-emerald-500/10 text-emerald-400',
  hostname: 'stroke-purple-500 fill-purple-500/10 text-purple-400',
  user: 'stroke-rose-500 fill-rose-500/10 text-rose-400',
  hash: 'stroke-text-muted fill-hover text-text-muted',
};

const D3_COLORS: Record<string, string> = {
  ip: '#38bdf8',
  process: '#fbbf24',
  filepath: '#34d399',
  hostname: '#a78bfa',
  user: '#f87171',
  hash: '#94a3b8',
};

interface GraphNode extends d3.SimulationNodeDatum {
  id: string;
  type: string;
  value: string;
  count: number;
}

interface GraphLink extends d3.SimulationLinkDatum<GraphNode> {
  source: string | GraphNode;
  target: string | GraphNode;
  weight: number;
}

export function EntityCorrelation() {
  const { records, setHighlightedEntity, highlightedEntity, setPage } = useForensicStore();
  const [searchFilter, setSearchFilter] = useState('');
  const [isFullscreen, setIsFullscreen] = useState(false);
  const svgRef = useRef<SVGSVGElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const zoomBehaviorRef = useRef<any>(null);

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

  // D3 Simulation Setup
  useEffect(() => {
    if (!svgRef.current || !containerRef.current || records.length === 0) return;

    // Clear previous SVG contents
    d3.select(svgRef.current).selectAll('*').remove();

    const width = containerRef.current.clientWidth || 600;
    const height = containerRef.current.clientHeight || 500;

    // Prepare nodes
    const nodes: GraphNode[] = Array.from(entities.entries()).map(([key, val]) => ({
      id: key,
      type: val.type,
      value: val.value,
      count: val.count,
    }));

    // Prepare links based on shared finding IDs
    const findingToEntities: Record<string, string[]> = {};
    entities.forEach((entity, key) => {
      entity.findingIds.forEach((fid) => {
        if (!findingToEntities[fid]) findingToEntities[fid] = [];
        findingToEntities[fid].push(key);
      });
    });

    const linksMap: Record<string, GraphLink> = {};
    Object.values(findingToEntities).forEach((eKeys) => {
      if (eKeys.length < 2) return;
      for (let i = 0; i < eKeys.length; i++) {
        for (let j = i + 1; j < eKeys.length; j++) {
          const u = eKeys[i];
          const v = eKeys[j];
          const linkId = u < v ? `${u}-${v}` : `${v}-${u}`;
          if (linksMap[linkId]) {
            linksMap[linkId].weight++;
          } else {
            linksMap[linkId] = { source: u, target: v, weight: 1 };
          }
        }
      }
    });

    const links = Object.values(linksMap);

    const svg = d3.select(svgRef.current)
      .attr('width', '100%')
      .attr('height', '100%')
      .attr('viewBox', `0 0 ${width} ${height}`);

    const g = svg.append('g');

    // Zoom setup
    const zoom = d3.zoom()
      .scaleExtent([0.2, 4])
      .on('zoom', (event) => {
        g.attr('transform', event.transform);
      });

    svg.call(zoom as any);
    zoomBehaviorRef.current = { zoom, svg };

    // Force simulation
    const simulation = d3.forceSimulation<GraphNode>(nodes)
      .force('link', d3.forceLink<GraphNode, GraphLink>(links).id((d) => d.id).distance(120))
      .force('charge', d3.forceManyBody().strength(-150))
      .force('center', d3.forceCenter(width / 2, height / 2))
      .force('collision', d3.forceCollide().radius((d: any) => Math.max(15, d.count * 2) + 10));

    // Draw Links
    const link = g.append('g')
      .selectAll('line')
      .data(links)
      .enter()
      .append('line')
      .attr('stroke', 'var(--border-active)')
      .attr('stroke-opacity', 0.6)
      .attr('stroke-width', (d) => Math.min(6, 1 + d.weight * 0.5));

    // Draw Nodes Group
    const node = g.append('g')
      .selectAll('.node')
      .data(nodes)
      .enter()
      .append('g')
      .attr('class', 'node')
      .call(d3.drag<any, GraphNode>()
        .on('start', dragstarted)
        .on('drag', dragged)
        .on('end', dragended) as any);

    // Node circles
    node.append('circle')
      .attr('r', (d) => Math.max(10, Math.min(25, 8 + d.count)))
      .attr('fill', (d) => D3_COLORS[d.type] || '#94a3b8')
      .attr('fill-opacity', 0.25)
      .attr('stroke', (d) => D3_COLORS[d.type] || '#94a3b8')
      .attr('stroke-width', 2)
      .attr('cursor', 'grab')
      .on('click', (event, d) => {
        handleEntityClick(d.value);
      });

    // Node Labels
    node.append('text')
      .attr('dy', (d) => Math.max(16, Math.min(30, 14 + d.count)))
      .attr('text-anchor', 'middle')
      .attr('fill', 'var(--text-primary)')
      .attr('font-size', '10px')
      .attr('font-family', 'monospace')
      .text((d) => d.value.length > 20 ? d.value.substring(0, 18) + '...' : d.value)
      .style('pointer-events', 'none');

    // Ticks
    simulation.on('tick', () => {
      link
        .attr('x1', (d: any) => d.source.x)
        .attr('y1', (d: any) => d.source.y)
        .attr('x2', (d: any) => d.target.x)
        .attr('y2', (d: any) => d.target.y);

      node
        .attr('transform', (d: any) => `translate(${d.x},${d.y})`);
    });

    function dragstarted(this: any, event: any, d: any) {
      if (!event.active) simulation.alphaTarget(0.3).restart();
      d.fx = d.x;
      d.fy = d.y;
      d3.select(this).select('circle').attr('cursor', 'grabbing');
    }

    function dragged(event: any, d: any) {
      d.fx = event.x;
      d.fy = event.y;
    }

    function dragended(this: any, event: any, d: any) {
      if (!event.active) simulation.alphaTarget(0);
      d.fx = null;
      d.fy = null;
      d3.select(this).select('circle').attr('cursor', 'grab');
    }

    return () => {
      simulation.stop();
    };
  }, [entities, records, isFullscreen]);

  const handleEntityClick = (value: string) => {
    setHighlightedEntity(highlightedEntity === value ? null : value);
  };

  const handleZoom = (direction: 'in' | 'out' | 'reset') => {
    if (!zoomBehaviorRef.current) return;
    const { zoom, svg } = zoomBehaviorRef.current;
    if (direction === 'reset') {
      svg.transition().duration(500).call(zoom.transform, d3.zoomIdentity);
    } else {
      svg.transition().duration(300).call(zoom.scaleBy, direction === 'in' ? 1.3 : 1 / 1.3);
    }
  };

  return (
    <div className="space-y-5 animate-fade-in text-text-primary h-[calc(100vh-140px)] flex flex-col">
      {/* Summary Row */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3 shrink-0">
        {Object.entries(typeCounts).map(([type, count]) => (
          <div key={type} className="bg-surface border border-border-subtle rounded-xl p-3 shadow-sm">
            <div className="text-[10px] text-text-muted uppercase font-bold tracking-wider mb-1">{type}s</div>
            <div className={`text-lg font-mono font-bold ${ENTITY_COLORS[type]?.split(' ').pop() || 'text-text-secondary'}`}>
              {count}
            </div>
          </div>
        ))}
      </div>

      {records.length === 0 ? (
        <div className="flex-1 flex items-center justify-center text-text-muted text-xs border border-dashed border-border-subtle rounded-2xl bg-surface p-6">
          No records to map correlations from. Ingest artifacts first.
        </div>
      ) : (
        <div className="flex-1 grid grid-cols-1 lg:grid-cols-[280px_1fr] gap-5 min-h-0">
          {/* Side Entity Selector */}
          <div className="bg-surface border border-border-subtle rounded-2xl flex flex-col min-h-0 overflow-hidden shadow-sm">
            <div className="px-4 py-3.5 border-b border-border-subtle flex items-center justify-between shrink-0">
              <span className="text-xs font-bold uppercase tracking-wider">Entity Navigator</span>
              <span className="text-[10px] font-mono text-text-muted bg-canvas border border-border-subtle px-2 py-0.5 rounded">{sortedEntities.length}</span>
            </div>

            <div className="px-3.5 py-2.5 border-b border-border-subtle shrink-0">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-text-muted absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  value={searchFilter}
                  onChange={(e) => setSearchFilter(e.target.value)}
                  placeholder="Filter by keyword..."
                  className="w-full bg-canvas border border-border-subtle text-text-primary text-xs rounded-lg pl-8.5 pr-3 py-1.5 focus:border-accent outline-none"
                />
              </div>
            </div>

            <div className="flex-1 overflow-y-auto divide-y divide-border-subtle">
              {sortedEntities.map(({ key, type, value, count }) => (
                <div
                  key={key}
                  onClick={() => handleEntityClick(value)}
                  className={`flex items-center gap-3 px-4 py-3 cursor-pointer transition-colors ${
                    highlightedEntity === value ? 'bg-accent/10 text-accent font-semibold' : 'hover:bg-hover/40'
                  }`}
                >
                  <div className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: D3_COLORS[type] || '#94a3b8' }} />
                  <span className="text-xs font-mono truncate flex-1 leading-none">{value}</span>
                  <span className="text-[10px] text-text-muted font-mono bg-canvas border border-border-subtle px-1.5 py-0.5 rounded-md leading-none">{count}</span>
                </div>
              ))}
              {sortedEntities.length === 0 && (
                <div className="p-8 text-center text-xs text-text-muted">No entities match filter</div>
              )}
            </div>
          </div>

          {/* D3 Map Workspace */}
          <div 
            className={isFullscreen 
              ? "fixed inset-0 z-50 bg-canvas flex flex-col p-5 animate-fade-in" 
              : "bg-surface border border-border-subtle rounded-2xl flex flex-col min-h-0 overflow-hidden relative shadow-sm"
            } 
            ref={containerRef}
          >
            <div className="px-4 py-3.5 border-b border-border-subtle flex items-center justify-between shrink-0">
              <div className="flex items-center gap-2">
                <Network className="w-4 h-4 text-accent" />
                <span className="text-xs font-bold uppercase tracking-wider">Correlation Map {isFullscreen && "(Fullscreen View)"}</span>
              </div>
              <div className="flex items-center gap-1.5">
                <button onClick={() => handleZoom('in')} className="p-1.5 rounded-lg border border-border-subtle hover:bg-hover text-text-secondary hover:text-text-primary transition-colors cursor-pointer" title="Zoom In"><ZoomIn className="w-3.5 h-3.5" /></button>
                <button onClick={() => handleZoom('out')} className="p-1.5 rounded-lg border border-border-subtle hover:bg-hover text-text-secondary hover:text-text-primary transition-colors cursor-pointer" title="Zoom Out"><ZoomOut className="w-3.5 h-3.5" /></button>
                <button onClick={() => handleZoom('reset')} className="p-1.5 rounded-lg border border-border-subtle hover:bg-hover text-text-secondary hover:text-text-primary transition-colors cursor-pointer" title="Reset View"><RotateCcw className="w-3.5 h-3.5" /></button>
                <button 
                  onClick={() => setIsFullscreen(!isFullscreen)} 
                  className="p-1.5 rounded-lg border border-border-subtle hover:bg-hover text-text-secondary hover:text-text-primary transition-colors cursor-pointer" 
                  title={isFullscreen ? "Exit Fullscreen" : "Fullscreen Map"}
                >
                  {isFullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>

            <div className="flex-1 min-h-0 relative bg-canvas/20">
              <svg ref={svgRef} className="w-full h-full cursor-grab active:cursor-grabbing" />
              
              {highlightedEntity ? (
                <div className="absolute bottom-4 left-4 right-4 md:right-auto bg-surface border border-border-subtle rounded-2xl p-4 max-w-md shadow-lg animate-slide-up max-h-[160px] overflow-y-auto">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-xs font-bold text-accent font-mono truncate">{highlightedEntity}</span>
                    <button onClick={() => setHighlightedEntity(null)} className="text-[10px] text-text-muted hover:text-text-primary cursor-pointer border border-border-subtle px-2 py-0.5 rounded bg-canvas">Clear Selection</button>
                  </div>
                  <div className="space-y-1.5">
                    {records
                      .filter((r) => r.value.includes(highlightedEntity) || r.extractedField.includes(highlightedEntity))
                      .slice(0, 10)
                      .map((r) => (
                        <div key={r.id} className="text-[11px] text-text-secondary border-l-2 border-border-active pl-2 leading-relaxed">
                          <span className="text-text-primary font-semibold">{r.extractedField}:</span> {r.forensicSignificance}
                        </div>
                      ))}
                  </div>
                </div>
              ) : (
                <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 text-center pointer-events-none">
                  <Network className="w-8 h-8 text-text-muted mx-auto opacity-55" />
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
