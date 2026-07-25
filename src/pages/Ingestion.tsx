import { useState, useCallback, useRef } from 'react';
import { Upload, FileText, Trash2, AlertTriangle, CheckCircle2, Loader2 } from 'lucide-react';
import { useForensicStore } from '../store';
import { calculateSHA256, calculateShannonEntropy, readMagicBytes } from '../utils/forensicUtils';
import { detectFileType } from '../parsers';
import type { IngestedFile, ArtifactType, ForensicFinding } from '../types';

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
    <div className="space-y-5">
      <div
        onDrop={handleDrop}
        onDragOver={handleDragOver}
        onDragLeave={() => setDragOver(false)}
        onClick={() => inputRef.current?.click()}
        className={`border-2 border-dashed rounded p-12 text-center cursor-pointer transition-colors ${
          dragOver
            ? 'border-[#00E676] bg-[#00E676]/5'
            : 'border-[#2A2E38] hover:border-[#3B404D] bg-[#15171C]'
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
        <Upload className={`w-10 h-10 mx-auto mb-3 ${dragOver ? 'text-[#00E676]' : 'text-[#6B7280]'}`} />
        <p className="text-sm text-[#F0F2F5] font-medium mb-1">Drop forensic artifacts here or click to browse</p>
        <p className="text-xs text-[#6B7280]">Supports .lnk, .evtx, .pf, .dat, .hiv, .png, .jpg, .bmp</p>
      </div>

      {store.files.length > 0 && (
        <div className="bg-[#15171C] border border-[#2A2E38] rounded overflow-hidden">
          <table className="w-full text-sm">
            <thead>
              <tr className="bg-[#1C1F26] text-[#9CA3AF] text-xs uppercase tracking-wider">
                <th className="px-4 py-2.5 text-left font-medium">File</th>
                <th className="px-4 py-2.5 text-left font-medium">Size</th>
                <th className="px-4 py-2.5 text-left font-medium">Magic Bytes</th>
                <th className="px-4 py-2.5 text-left font-medium">SHA-256</th>
                <th className="px-4 py-2.5 text-left font-medium">Status</th>
                <th className="px-4 py-2.5 text-right font-medium">Records</th>
                <th className="px-4 py-2.5 w-10"></th>
              </tr>
            </thead>
            <tbody>
              {store.files.map((f) => (
                <tr key={f.id} className="border-t border-[#2A2E38] hover:bg-[#1C1F26]">
                  <td className="px-4 py-2.5 font-mono text-[#F0F2F5] text-xs">
                    <FileText className="w-3.5 h-3.5 inline mr-1.5 text-[#6B7280]" />
                    {f.name}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[#9CA3AF] text-xs">
                    {f.size > 1048576 ? `${(f.size / 1048576).toFixed(1)} MB` : `${(f.size / 1024).toFixed(1)} KB`}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[#9CA3AF] text-xs">{f.magicBytes || '...'}</td>
                  <td className="px-4 py-2.5 font-mono text-[#6B7280] text-xs max-w-[120px] truncate">
                    {f.sha256 ? `${f.sha256.substring(0, 16)}...` : '...'}
                  </td>
                  <td className="px-4 py-2.5">
                    {f.status === 'hashing' || f.status === 'parsing' ? (
                      <span className="inline-flex items-center gap-1.5 text-xs text-sky-500">
                        <Loader2 className="w-3 h-3 animate-spin" />
                        {f.status === 'hashing' ? 'Hashing...' : 'Parsing...'}
                      </span>
                    ) : f.status === 'error' ? (
                      <span className="text-xs text-rose-500 flex items-center gap-1">
                        <AlertTriangle className="w-3 h-3" />
                        Error
                      </span>
                    ) : (
                      <span className="text-xs text-emerald-500 flex items-center gap-1">
                        <CheckCircle2 className="w-3 h-3" />
                        Complete
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs text-right text-[#9CA3AF]">
                    {f.recordCount > 0 ? f.recordCount : '—'}
                  </td>
                  <td className="px-4 py-2.5">
                    <button
                      onClick={(e) => { e.stopPropagation(); store.removeFile(f.id); }}
                      className="p-1 text-[#6B7280] hover:text-rose-500 transition-colors"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {entropyWarning && (
        <div className="bg-amber-500/10 border-l-2 border-amber-500 p-3 rounded-r">
          <div className="flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-500 mt-0.5 shrink-0" />
            <p className="text-sm text-amber-500">
              Shannon Entropy of {entropyWarning.entropy.toFixed(2)} detected in <span className="font-mono font-medium">{entropyWarning.name}</span>. Possible steganography or encrypted payload.
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
