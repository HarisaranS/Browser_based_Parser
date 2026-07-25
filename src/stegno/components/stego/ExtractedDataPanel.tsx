import { useState } from 'react';
import { FileText, Hexagon, Check, ScanSearch, Download, AlertTriangle } from 'lucide-react';
import type { ExtractedData } from './types/StegoReport';

interface ExtractedDataPanelProps {
  data: ExtractedData | null;
  onDownloadBinary?: () => void;
}

export default function ExtractedDataPanel({ data, onDownloadBinary }: ExtractedDataPanelProps) {
  const [copiedHex, setCopiedHex] = useState(false);
  const [copiedText, setCopiedText] = useState(false);
  const [viewMode, setViewMode] = useState<'text' | 'hex' | 'candidates'>('text');

  const copyToClipboard = async (text: string, type: 'hex' | 'text' | 'candidates') => {
    try {
      await navigator.clipboard.writeText(text);
      if (type === 'hex') {
        setCopiedHex(true);
        setTimeout(() => setCopiedHex(false), 2000);
      } else if (type === 'text') {
        setCopiedText(true);
        setTimeout(() => setCopiedText(false), 2000);
      }
    } catch {
      // silently fail
    }
  };

  const confidenceColors = {
    high: 'text-emerald-400',
    medium: 'text-amber-400',
    low: 'text-slate-500',
  };

  // Handle null/undefined data
  if (!data) {
    return (
      <div className="rounded-lg border border-edge bg-panel p-4">
        <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200">
          <FileText className="h-4 w-4 text-accent" />
          Extracted LSB Data
        </h3>
        <div className="rounded bg-ink/50 p-6 text-center">
          <p className="text-sm text-slate-500">No data has been extracted yet.</p>
          <p className="text-xs text-slate-600 mt-1">Upload an image and run analysis to see extraction results.</p>
        </div>
      </div>
    );
  }

  const hasBinaryData = data.signatures.length > 0 || (data.byteLength > 0 && data.isBinary);
  const hasText = data.text && data.text.length > 0;
  const hasCandidates = data.candidates && data.candidates.length > 0;

  return (
    <div className="rounded-lg border border-edge bg-panel p-4">
      <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200">
        <FileText className="h-4 w-4 text-accent" />
        Extracted LSB Data
      </h3>
      <p className="mb-3 text-xs text-slate-500">
        Data extracted from the Least Significant Bits of pixel channels. Attempts to recover hidden payloads and detect embedded file signatures.
      </p>

      <div className="mb-3 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <span className="text-xs text-slate-500">Confidence:</span>
          <span className={`text-xs font-medium ${confidenceColors[data.confidence]}`}>
            {data.confidence.toUpperCase()}
          </span>
        </div>
        <div className="flex items-center gap-3 text-xs text-slate-500">
          <span>Channels: <span className="font-mono text-slate-300">{data.channels.join(', ')}</span></span>
          <span>{data.byteLength.toLocaleString()} bytes</span>
        </div>
      </div>

      {/* Binary data warning */}
      {hasBinaryData && data.signatures.length === 0 && (
        <div className="mb-3 rounded border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-300">
          <AlertTriangle className="inline h-3 w-3 mr-1" />
          Binary data detected but no known signatures matched. This may be encrypted, compressed, or custom-formatted data.
        </div>
      )}

      {/* Signatures */}
      {data.signatures.length > 0 && (
        <div className="mb-3 rounded border border-emerald-500/30 bg-emerald-500/10 p-3">
          <p className="mb-2 flex items-center gap-2 text-xs font-medium text-emerald-300">
            <ScanSearch className="h-3.5 w-3.5" />
            Embedded Signatures Detected ({data.signatures.length})
          </p>
          <div className="space-y-1">
            {data.signatures.map((sig, i) => (
              <div key={i} className="flex items-center justify-between text-xs">
                <span className="font-mono text-emerald-300">{sig.type}</span>
                <span className="text-slate-400">{sig.description}</span>
                <span className="font-mono text-slate-500">offset {sig.offset}</span>
              </div>
            ))}
          </div>
          {onDownloadBinary && (
            <button
              type="button"
              onClick={onDownloadBinary}
              className="mt-2 flex items-center gap-1.5 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 text-[11px] text-emerald-300 transition-colors hover:border-emerald-500/60 hover:text-emerald-200"
            >
              <Download className="h-3 w-3" />
              Download Binary ({data.byteLength.toLocaleString()} bytes)
            </button>
          )}
        </div>
      )}

      {/* No data warning */}
      {data.byteLength === 0 && (
        <div className="mb-3 rounded border border-slate-500/30 bg-slate-500/10 px-3 py-2 text-xs text-slate-400">
          No data was extracted from the image LSBs. This could mean:
          <ul className="mt-1 list-inside list-disc">
            <li>The image does not contain embedded data</li>
            <li>The data is encrypted or compressed</li>
            <li>Different extraction parameters are needed</li>
          </ul>
        </div>
      )}

      {/* View mode selector */}
      {data.byteLength > 0 && (
        <div className="mb-2 flex gap-2">
          <button
            type="button"
            onClick={() => setViewMode('text')}
            className={`rounded px-3 py-1.5 text-xs font-medium transition-colors ${
              viewMode === 'text'
                ? 'bg-accent text-ink'
                : 'bg-ink text-slate-400 hover:text-slate-200'
            }`}
          >
            Text View
          </button>
          <button
            type="button"
            onClick={() => setViewMode('hex')}
            className={`rounded px-3 py-1.5 text-xs font-medium transition-colors ${
              viewMode === 'hex'
                ? 'bg-accent text-ink'
                : 'bg-ink text-slate-400 hover:text-slate-200'
            }`}
          >
            Hex View
          </button>
          {hasCandidates && (
            <button
              type="button"
              onClick={() => setViewMode('candidates')}
              className={`rounded px-3 py-1.5 text-xs font-medium transition-colors ${
                viewMode === 'candidates'
                  ? 'bg-accent text-ink'
                  : 'bg-ink text-slate-400 hover:text-slate-200'
              }`}
            >
              Candidates
            </button>
          )}
        </div>
      )}

      {/* Content display */}
      {data.byteLength > 0 && (
        <div className="relative rounded bg-ink/50 p-3">
          <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-all font-mono text-xs leading-relaxed text-slate-300">
            {viewMode === 'text' 
              ? (hasText ? data.text : '(Binary data - no readable text)')
              : viewMode === 'hex' 
                ? data.hex 
                : viewMode === 'candidates' && hasCandidates
                  ? data.candidates.map((c, i) => 
                      `Candidate ${i + 1} (${c.channels}):\n` +
                      `  Entropy: ${c.entropy.toFixed(2)}\n` +
                      `  Signatures: ${c.signatureCount}\n` +
                      `  Printable: ${(c.printableRatio * 100).toFixed(1)}%\n` +
                      `  Score: ${c.score}\n` +
                      `  Bytes: ${c.bytes.length.toLocaleString()}\n\n`
                    ).join('')
                  : data.hex
            }
          </pre>
          <div className="mt-2 flex justify-end gap-2">
            <button
              type="button"
              onClick={() => copyToClipboard(
                viewMode === 'text' ? data.text : 
                viewMode === 'hex' ? data.hex : 
                viewMode === 'candidates' && hasCandidates ? data.candidates.map((c, i) => 
                  `Candidate ${i + 1} (${c.channels}): Entropy=${c.entropy.toFixed(2)}, Signatures=${c.signatureCount}, Printable=${(c.printableRatio * 100).toFixed(1)}%, Score=${c.score}, Bytes=${c.bytes.length.toLocaleString()}`
                ).join('\n') : data.hex, 
                viewMode as 'hex' | 'text' | 'candidates'
              )}
              className="flex items-center gap-1.5 rounded border border-edge bg-ink px-2 py-1 text-[11px] text-slate-400 transition-colors hover:border-accent/60 hover:text-slate-200"
            >
              {viewMode === 'hex' ? (
                copiedHex ? <Check className="h-3 w-3 text-emerald-400" /> : <Hexagon className="h-3 w-3" />
              ) : (
                copiedText ? <Check className="h-3 w-3 text-emerald-400" /> : <FileText className="h-3 w-3" />
              )}
              Copy {viewMode === 'text' ? 'Text' : viewMode === 'hex' ? 'Hex' : 'Candidates'}
            </button>
          </div>
        </div>
      )}

      {/* Low confidence warning */}
      {data.confidence === 'low' && data.signatures.length === 0 && data.byteLength > 0 && !hasText && (
        <div className="mt-3 rounded border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-300">
          Low confidence extraction. The data may be binary, encrypted, or not present. Try adjusting extraction parameters or use specialized steganography tools.
        </div>
      )}
    </div>
  );
}
