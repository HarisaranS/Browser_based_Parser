import { useState, useMemo } from 'react';
import { Grid3X3 } from 'lucide-react';
import type { BitPlaneData } from './types/StegoReport';

interface BitPlaneViewerProps {
  bitPlanes: BitPlaneData[];
}

export default function BitPlaneViewer({ bitPlanes }: BitPlaneViewerProps) {
  const [selectedChannel, setSelectedChannel] = useState<'R' | 'G' | 'B' | 'combined'>('combined');
  const [selectedBit, setSelectedBit] = useState(0);
  const [zoom, setZoom] = useState(1);

  const planes = useMemo(() => {
    return bitPlanes.filter(p => p.channel === selectedChannel);
  }, [bitPlanes, selectedChannel]);

  const currentPlane = planes.find(p => p.bitIndex === selectedBit);

  const channels: Array<'R' | 'G' | 'B' | 'combined'> = ['R', 'G', 'B', 'combined'];

  return (
    <div className="rounded-lg border border-edge bg-panel p-4">
      <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200">
        <Grid3X3 className="h-4 w-4 text-accent" />
        Bit Plane Visualization
      </h3>
      <p className="mb-3 text-xs text-slate-500">
        Visualize individual bit planes. Each plane shows the distribution of a specific bit position across the image.
      </p>

      <div className="mb-3 flex flex-wrap gap-2">
        {channels.map((ch) => (
          <button
            key={ch}
            onClick={() => setSelectedChannel(ch)}
            className={`rounded px-3 py-1 text-xs font-medium transition-colors ${
              selectedChannel === ch
                ? 'bg-accent text-ink'
                : 'bg-ink text-slate-400 hover:text-slate-200'
            }`}
          >
            {ch.toUpperCase()}
          </button>
        ))}
      </div>

      <div className="mb-3 flex flex-wrap gap-2">
        {Array.from({ length: 8 }, (_, i) => (
          <button
            key={i}
            onClick={() => setSelectedBit(i)}
            className={`rounded px-2 py-1 text-xs font-mono transition-colors ${
              selectedBit === i
                ? 'bg-accent text-ink'
                : 'bg-ink text-slate-400 hover:text-slate-200'
            }`}
          >
            Bit {i}
          </button>
        ))}
      </div>

      <div className="mb-3 flex items-center gap-2">
        <span className="text-xs text-slate-500">Zoom:</span>
        <input
          type="range"
          min="1"
          max="10"
          step="1"
          value={zoom}
          onChange={(e) => setZoom(Number(e.target.value))}
          className="h-1 w-32"
        />
        <span className="w-8 text-right font-mono text-xs text-slate-400">{zoom}x</span>
      </div>

      {currentPlane ? (
        <div className="flex items-center justify-center overflow-auto rounded bg-ink p-2">
          <img
            src={currentPlane.dataUrl}
            alt={`Bit plane ${selectedBit} - ${selectedChannel}`}
            style={{ transform: `scale(${zoom})`, imageRendering: 'pixelated' }}
            className="max-w-full origin-top-left"
          />
        </div>
      ) : (
        <div className="flex items-center justify-center rounded bg-ink p-8 text-sm text-slate-500">
          No bit plane data available
        </div>
      )}
    </div>
  );
}
