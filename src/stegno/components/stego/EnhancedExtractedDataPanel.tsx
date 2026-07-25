import React, { useState } from 'react';
import type { ExtractedData } from './type-defs';

interface ExtractedDataPanelProps {
  data: ExtractedData;
  onDownloadBinary?: () => void;
}

export const EnhancedExtractedDataPanel: React.FC<ExtractedDataPanelProps> = ({ data, onDownloadBinary }) => {
  const [selectedOffset, setSelectedOffset] = useState<number>(0);
  const [bytesPerLine, setBytesPerLine] = useState<number>(16);
  const [zoomLevel, setZoomLevel] = useState<number>(10);
  const [viewMode, setViewMode] = useState<'hex' | 'fullhex' | 'candidates'>('hex');

  const formatHex = (offset: number) => {
    const hex = data.hex.slice(offset * 2, (offset + 1) * 2);
    return hex.padStart(2, '0');
  };

  const formatAscii = (offset: number) => {
    let ascii = '';
    for (let i = 0; i < bytesPerLine && offset + i < (data.bytes?.length || 0); i++) {
      const byte = parseInt(formatHex(offset + i), 16);
      ascii += byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : '.';
    }
    return ascii;
  };

  const formatHexBlock = (offset: number) => {
    let hex = '';
    let ascii = '';

    for (let i = 0; i < bytesPerLine && offset + i < (data.bytes?.length || 0); i++) {
      hex += formatHex(offset + i).toUpperCase() + ' ';
      if ((i + 1) % 4 === 0) hex += ' ';

      const byte = parseInt(formatHex(offset + i), 16);
      ascii += byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : '.';
    }

    return { hex: hex.trimRight(), ascii };
  };

  const renderHexView = (offset: number) => {
    const lines: React.JSX.Element[] = [];
    const bytesPerPage = bytesPerLine * 16; // Show 16 lines at a time
    const startOffset = offset;
    const endOffset = Math.min(startOffset + bytesPerPage, data.bytes?.length || 0);
    let currentOffset = startOffset;

    for (let i = startOffset; i < endOffset; i += bytesPerLine) {
      const { hex, ascii } = formatHexBlock(currentOffset);
      lines.push(
        <div key={i} className="flex gap-2 text-xs font-mono">
          <div className="w-16 shrink-0">
            <span className="text-gray-400">{currentOffset.toString(16).padStart(8, '0')}:</span>
          </div>
          <div className="flex-1">
            {hex.split(' ').map((byte, j) => (
              <span
                key={j}
                className={`inline-block w-3 ${byte === '00' ? 'text-gray-600' : 'text-cyan-500'}`}
                title={`Offset ${currentOffset + j}`}
              >
                {byte.toUpperCase()}
              </span>
            ))}
            <span className="ml-4 text-gray-500">|{ascii}</span>
          </div>
        </div>
      );
      currentOffset += bytesPerLine;
    }

    return lines;
  };

  const calculatePercentage = (offset: number) => {
    return ((offset / (data.bytes?.length || 1)) * 100).toFixed(2);
  };

  return (
    <div className="space-y-6 p-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold text-white mb-2">Extracted Data</h2>
          <div className="flex gap-4 text-sm text-gray-400">
            <span>{(data.bytes?.length || 0)} bytes</span>
            <span>{data.channels.length} channels</span>
            <span>Confidence: {data.confidence}</span>
          </div>
        </div>
        {onDownloadBinary && (
          <button
            onClick={onDownloadBinary}
            className="flex items-center gap-2 px-6 py-3 bg-emerald-600 hover:bg-emerald-700 text-white rounded-lg font-semibold transition-colors"
          >
            <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />
            </svg>
            Download Binary
          </button>
        )}
      </div>

      {/* Signatures */}
      {data.signatures.length > 0 && (
        <div className="bg-blue-900/20 border border-blue-500/30 rounded-lg p-4">
          <h3 className="text-lg font-semibold text-blue-400 mb-3 flex items-center gap-2">
            <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
            </svg>
            Detected Signatures
          </h3>
          <div className="space-y-2">
            {data.signatures.map((sig: any, index: number) => (
              <div key={index} className="flex items-start gap-3 text-sm">
                <span className={`px-2 py-1 rounded text-xs font-mono ${
                  sig.type === 'PDF' ? 'bg-red-500/20 text-red-400' :
                  sig.type === 'ZIP' ? 'bg-green-500/20 text-green-400' :
                  sig.type === 'GZIP' ? 'bg-cyan-500/20 text-cyan-400' :
                  'bg-purple-500/20 text-purple-400'
                }`}>
                  {sig.type}
                </span>
                <div>
                  <span className="text-white">{sig.description}</span>
                  <span className="text-gray-400 ml-2">at offset {sig.offset}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Readable Text */}
      {data.text && data.text.length > 0 && (
        <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
          <h3 className="text-lg font-semibold text-white mb-2">Readable Text</h3>
          <pre className="text-sm text-gray-300 font-mono whitespace-pre-wrap break-words max-h-60 overflow-y-auto">
            {data.text}
          </pre>
        </div>
      )}

      {/* View Mode Selector */}
      {data.byteLength > 0 && (
        <div className="flex gap-2 mb-4">
          <button
            type="button"
            onClick={() => setViewMode('hex')}
            className={`px-3 py-1.5 rounded text-xs font-medium transition-colors ${
              viewMode === 'hex' ? 'bg-accent text-ink' : 'bg-ink text-slate-400 hover:text-slate-200'
            }`}
          >
            Paginated Hex
          </button>
          <button
            type="button"
            onClick={() => setViewMode('fullhex')}
            className={`px-3 py-1.5 rounded text-xs font-medium transition-colors ${
              viewMode === 'fullhex' ? 'bg-accent text-ink' : 'bg-ink text-slate-400 hover:text-slate-200'
            }`}
          >
            Full Hex Text
          </button>
        </div>
      )}

      {/* Hex View */}
      <div className="bg-gray-900/50 border border-gray-700 rounded-lg p-4">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-lg font-semibold text-white">Hex View</h3>
          <div className="flex gap-2">
            <select
              value={bytesPerLine}
              onChange={(e) => setBytesPerLine(parseInt(e.target.value))}
              className="bg-gray-800 border border-gray-700 rounded px-2 py-1 text-sm text-white"
            >
              <option value={8}>8 bytes/line</option>
              <option value={16}>16 bytes/line</option>
              <option value={32}>32 bytes/line</option>
            </select>
            <input
              type="range"
              min={5}
              max={20}
              value={zoomLevel}
              onChange={(e) => setZoomLevel(parseInt(e.target.value))}
              className="w-24"
            />
            <span className="text-sm text-gray-400">{zoomLevel}px</span>
          </div>
        </div>
      {viewMode === 'fullhex' ? (
        <div className="bg-gray-900/50 border border-gray-700 rounded-lg p-4">
          <h3 className="text-lg font-semibold text-white mb-2">Full Hex Text</h3>
          <pre className="text-xs font-mono whitespace-pre-wrap break-all text-slate-300 max-h-96 overflow-auto">
            {data.hex}
          </pre>
        </div>
      ) : (
        <div className="bg-gray-900/50 border border-gray-700 rounded-lg p-4">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-lg font-semibold text-white">Hex View</h3>
            <div className="flex gap-2">
              <select
                value={bytesPerLine}
                onChange={(e) => setBytesPerLine(parseInt(e.target.value))}
                className="bg-gray-800 border border-gray-700 rounded px-2 py-1 text-sm text-white"
              >
                <option value={8}>8 bytes/line</option>
                <option value={16}>16 bytes/line</option>
                <option value={32}>32 bytes/line</option>
              </select>
              <input
                type="range"
                min={5}
                max={20}
                value={zoomLevel}
                onChange={(e) => setZoomLevel(parseInt(e.target.value))}
                className="w-24"
              />
              <span className="text-sm text-gray-400">{zoomLevel}px</span>
            </div>
          </div>
          <div className="text-xs font-mono">
            {Array.isArray(renderHexView(selectedOffset)) && renderHexView(selectedOffset)}
          </div>
        </div>
      )}
      </div>

      {/* Controls */}
      <div className="flex items-center gap-4">
        <button
          onClick={() => setSelectedOffset(Math.max(0, selectedOffset - bytesPerLine))}
          disabled={selectedOffset === 0}
          className="px-4 py-2 bg-gray-800 hover:bg-gray-700 disabled:bg-gray-900 disabled:cursor-not-allowed text-white rounded transition-colors"
        >
          Previous
        </button>
        <span className="text-sm text-gray-400">
          {calculatePercentage(selectedOffset)}%
        </span>
        <button
          onClick={() => setSelectedOffset(Math.min((data.bytes?.length || 0) - bytesPerLine, selectedOffset + bytesPerLine))}
          disabled={selectedOffset >= (data.bytes?.length || 0) - bytesPerLine}
          className="px-4 py-2 bg-gray-800 hover:bg-gray-700 disabled:bg-gray-900 disabled:cursor-not-allowed text-white rounded transition-colors"
        >
          Next
        </button>
        <button
          onClick={() => setSelectedOffset(0)}
          className="px-4 py-2 bg-gray-800 hover:bg-gray-700 text-white rounded transition-colors"
        >
          Top
        </button>
        <button
          onClick={() => setSelectedOffset(Math.floor((data.bytes?.length || 0) / 2))}
          className="px-4 py-2 bg-gray-800 hover:bg-gray-700 text-white rounded transition-colors"
        >
          Middle
        </button>
        <button
          onClick={() => setSelectedOffset((data.bytes?.length || 0) - bytesPerLine)}
          disabled={selectedOffset >= (data.bytes?.length || 0) - bytesPerLine}
          className="px-4 py-2 bg-gray-800 hover:bg-gray-700 disabled:bg-gray-900 disabled:cursor-not-allowed text-white rounded transition-colors"
        >
          Bottom
        </button>
      </div>

      {/* Byte Preview */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-3">Byte Preview</h3>
        <div className="grid grid-cols-16 gap-1 text-xs font-mono">
          {Array.from({ length: 16 }).map((_, i) => (
            <div key={i} className="bg-gray-900 p-1 rounded text-center">
              <div className="text-gray-500 mb-1">{formatHex(selectedOffset + i)}</div>
              <div className="text-cyan-400">{formatHex(selectedOffset + i)}</div>
              <div className="text-gray-400">{formatAscii(selectedOffset + i)}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
