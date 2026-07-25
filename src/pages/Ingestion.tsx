import { useState, useCallback, useRef } from 'react';
import { Upload, FileText, Trash2, AlertTriangle, CheckCircle2, Loader2 } from 'lucide-react';
import { useForensicStore } from '../store';
import { calculateSHA256, calculateShannonEntropy, readMagicBytes } from '../utils/forensicUtils';
import { detectFileType } from '../parsers';
import type { IngestedFile, ForensicFinding } from '../types';

const MAX_FILE_SIZE = 256 * 1024 * 1024;
const MAX_TOTAL_SIZE = 512 * 1024 * 1024;
const WORKER_TIMEOUT_MS = 300_000;

function safeId(): string {
  try { return crypto.randomUUID(); } catch { return Math.random().toString(36).slice(2); }
}

export function Ingestion() {
  const store = useForensicStore();
  const [dragOver, setDragOver] = useState(false);
  const [entropyWarning, setEntropyWarning] = useState<{ name: string; entropy: number } | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const processFile = useCallback(async (file: File) => {
    if (file.size > MAX_FILE_SIZE) {
      throw new Error(`File too large: ${(file.size / 1048576).toFixed(1)}MB exceeds 50MB limit`);
    }
    if (store.totalBytesIngested + file.size > MAX_TOTAL_SIZE) {
      throw new Error(`Total ingestion would exceed 100MB limit (${((store.totalBytesIngested + file.size) / 1048576).toFixed(1)}MB)`);
    }

    const fileId = safeId();
    const arrayBuffer = await file.arrayBuffer();

    const ingestedFile: IngestedFile = {
      id: fileId,
      name: file.name,
      size: file.size,
      sha256: '',
      magicBytes: '',
      detectedType: 'unknown',
      status: 'hashing',
      recordCount: 0,
      entropy: 0,
      ingestedAt: new Date().toISOString(),
    };

    store.addFile(ingestedFile);
    store.addBytesIngested(file.size);

    try {
      const sha256 = await calculateSHA256(file);
      const magicBytes = readMagicBytes(arrayBuffer);
      const entropy = calculateShannonEntropy(arrayBuffer);
      const detectedType = detectFileType(file.name, arrayBuffer);

      store.updateFile(fileId, { sha256, magicBytes, detectedType, entropy, status: 'parsing' });
      store.setIsParsing(true);
      store.setParsingProgress(`Parsing ${file.name}...`);

      const findings: ForensicFinding[] = await new Promise((resolve, reject) => {
        const worker = new Worker(new URL('../workers/parserWorker.ts', import.meta.url), { type: 'module' });
        const timeoutId = setTimeout(() => {
          worker.terminate();
          reject(new Error(`Parsing timed out after ${WORKER_TIMEOUT_MS / 1000}s`));
        }, WORKER_TIMEOUT_MS);
        worker.onmessage = (e: MessageEvent<{ ok: boolean; findings?: ForensicFinding[]; error?: string }>) => {
          clearTimeout(timeoutId);
          if (e.data.ok) resolve(e.data.findings!);
          else reject(new Error(e.data.error));
          worker.terminate();
        };
        worker.onerror = (err) => { clearTimeout(timeoutId); reject(new Error(err.message)); worker.terminate(); };
        worker.postMessage({ buffer: arrayBuffer, fileType: detectedType, fileName: file.name }, [arrayBuffer]);
      });

      store.addRecords(findings);
      store.updateFile(fileId, { status: 'complete', recordCount: findings.length });

      if (detectedType === 'image' && entropy > 7.8) {
        setEntropyWarning({ name: file.name, entropy });
      }
    } catch (err) {
      store.updateFile(fileId, {
        status: 'error',
        errorMessage: err instanceof Error ? err.message : 'Unknown parsing error',
      });
    } finally {
      store.setIsParsing(false);
      store.setParsingProgress('');
    }
  }, [store]);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setDragOver(false);
    const files = Array.from(e.dataTransfer.files);
    for (const f of files) processFile(f);
  }, [processFile]);

  const handleDragOver = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setDragOver(true);
  }, []);

  const handleFileInput = useCallback((e: React.ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(e.target.files || []);
    for (const f of files) processFile(f);
    if (inputRef.current) inputRef.current.value = '';
  }, [processFile]);

  return (
    <div className="space-y-6 animate-fade-in text-text-primary">
      {/* Upload Zone */}
      <div
        onDrop={handleDrop}
        onDragOver={handleDragOver}
        onDragLeave={() => setDragOver(false)}
        onClick={() => inputRef.current?.click()}
        className={`border-2 border-dashed rounded-2xl p-10 text-center cursor-pointer transition-all duration-300 ${
          dragOver
            ? 'border-accent bg-accent/5 shadow-[0_0_15px_rgba(0,245,155,0.05)]'
            : 'border-border-subtle hover:border-border-active bg-surface hover:bg-hover/20'
        }`}
      >
        <input
          ref={inputRef}
          type="file"
          multiple
          accept=".lnk,.hiv,.reg,.evtx,.pf,.png,.jpg,.jpeg,.bmp"
          onChange={handleFileInput}
          className="hidden"
        />
        <Upload className={`w-10 h-10 mx-auto mb-4 transition-colors ${dragOver ? 'text-accent' : 'text-text-muted'}`} />
        <p className="text-sm text-text-primary font-bold mb-1">Drag and drop forensic files or click to navigate</p>
        <p className="text-xs text-text-muted">Compatible extensions: .lnk, .evtx, .pf, .reg, .hiv, .png, .jpg, .bmp (Max 256MB per file)</p>
      </div>

      {/* Ingestion Table */}
      {store.files.length > 0 && (
        <div className="bg-surface border border-border-subtle rounded-2xl overflow-hidden shadow-sm">
          <div className="px-5 py-3.5 border-b border-border-subtle flex items-center justify-between">
            <span className="text-xs font-bold uppercase tracking-wider text-text-primary">Evidence Pipeline Ingestion Queue</span>
            <div className="flex items-center gap-3">
              <span className="text-[10px] text-text-muted font-mono bg-canvas px-2.5 py-1 rounded border border-border-subtle">{store.files.length} Ingested Elements</span>
              <button
                onClick={() => store.clearAll()}
                className="text-[10px] font-bold text-severity-critical border border-severity-critical/20 bg-severity-critical/5 px-2.5 py-1 rounded-xl hover:bg-severity-critical/10 transition-colors cursor-pointer"
              >
                Clear Pipeline
              </button>
            </div>
          </div>
          
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="bg-hover/50 text-text-secondary border-b border-border-subtle text-[10px] uppercase font-bold tracking-wider">
                  <th className="px-5 py-3 text-left font-semibold">Artifact Name</th>
                  <th className="px-5 py-3 text-left font-semibold">Size</th>
                  <th className="px-5 py-3 text-left font-semibold">Magic Signature</th>
                  <th className="px-5 py-3 text-left font-semibold">SHA-256 Digest</th>
                  <th className="px-5 py-3 text-left font-semibold">Entropy</th>
                  <th className="px-5 py-3 text-left font-semibold">Parsing Status</th>
                  <th className="px-5 py-3 text-right font-semibold">Extracted Records</th>
                  <th className="px-5 py-3 w-10"></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {store.files.map((f) => (
                  <tr key={f.id} className="hover:bg-hover/40 transition-colors">
                    <td className="px-5 py-3 font-mono text-text-primary font-medium flex items-center gap-2">
                      <FileText className="w-3.5 h-3.5 text-text-muted shrink-0" />
                      {f.name}
                    </td>
                    <td className="px-5 py-3 font-mono text-text-secondary">
                      {f.size > 1048576 ? `${(f.size / 1048576).toFixed(2)} MB` : `${(f.size / 1024).toFixed(1)} KB`}
                    </td>
                    <td className="px-5 py-3 font-mono text-text-secondary">{f.magicBytes || 'Computing...'}</td>
                    <td className="px-5 py-3 font-mono text-text-muted max-w-[140px] truncate" title={f.sha256}>
                      {f.sha256 || 'Hashing...'}
                    </td>
                    <td className="px-5 py-3 font-mono text-text-secondary">
                      {f.entropy > 0 ? f.entropy.toFixed(3) : 'Calculating...'}
                    </td>
                    <td className="px-5 py-3">
                      {f.status === 'hashing' || f.status === 'parsing' ? (
                        <span className="inline-flex items-center gap-1.5 text-severity-info">
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          {f.status === 'hashing' ? 'Hashing...' : 'Parsing...'}
                        </span>
                      ) : f.status === 'error' ? (
                        <span className="inline-flex items-center gap-1 text-severity-critical">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          Error
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-accent">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Complete
                        </span>
                      )}
                    </td>
                    <td className="px-5 py-3 font-mono text-right text-text-secondary font-semibold">
                      {f.recordCount > 0 ? f.recordCount.toLocaleString() : '—'}
                    </td>
                    <td className="px-5 py-3">
                      <button
                        onClick={(e) => { e.stopPropagation(); store.removeFile(f.id); }}
                        className="p-1 text-text-muted hover:text-severity-critical transition-colors cursor-pointer"
                        title="Delete file"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Entropy Alert Banner */}
      {entropyWarning && (
        <div className="bg-severity-high/10 border border-severity-high/20 p-4 rounded-xl flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-severity-high mt-0.5 shrink-0" />
          <div>
            <h4 className="text-xs font-bold uppercase tracking-wider text-severity-high">High Shannon Entropy Warning</h4>
            <p className="text-xs text-text-secondary mt-1 leading-relaxed">
              Shannon Entropy of <span className="font-mono font-bold">{entropyWarning.entropy.toFixed(3)}</span> detected in file <span className="font-mono font-bold text-text-primary">{entropyWarning.name}</span>. This exceeds standard metadata values, indicating potential payload encryption, packed binaries, or steganography content.
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
