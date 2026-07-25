import { useCallback, useState } from 'react';
import { useDropzone } from 'react-dropzone';
import { UploadCloud, AlertTriangle, FileCheck2, Loader2 } from 'lucide-react';
import { detectArtifactType } from '../parsers/magicBytes';
import { parseLnk } from '../parsers/lnk';
import { parseEvtx } from '../parsers/evtx';
import type { Finding } from '../parsers/types';

const MAX_SIZE = 30 * 1024 * 1024; // 30MB

interface UploadZoneProps {
  onFindings: (findings: Finding[], fileName: string) => void;
  onError: (message: string) => void;
}

export default function UploadZone({ onFindings, onError }: UploadZoneProps) {
  const [busy, setBusy] = useState(false);

  const handleFile = useCallback(
    async (file: File) => {
      onError('');
      if (file.size > MAX_SIZE) {
        onError(`File "${file.name}" is ${Math.round(file.size / 1024)} KB — exceeds the 5MB limit.`);
        return;
      }
      setBusy(true);
      try {
        const buffer = await file.arrayBuffer();
        const bytes = new Uint8Array(buffer);
        const type = detectArtifactType(bytes);
        if (type === 'UNKNOWN') {
          onError(
            `Unrecognized artifact: "${file.name}". File type is determined by content bytes, not extension. Expected a Windows .lnk shortcut or an .evtx event log.`,
          );
          return;
        }
        let findings: Finding[];
        if (type === 'LNK') {
          findings = parseLnk(buffer, file.name);
        } else {
          findings = await parseEvtx(buffer, file.name);
        }
        if (findings.length === 0) {
          onError(`Parsed "${file.name}" (${type}) but no findings were produced.`);
          return;
        }
        onFindings(findings, file.name);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        onError(`Failed to parse "${file.name}": ${msg}`);
      } finally {
        setBusy(false);
      }
    },
    [onFindings, onError],
  );

  const onDrop = useCallback(
    (accepted: File[]) => {
      accepted.forEach((f) => void handleFile(f));
    },
    [handleFile],
  );

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop,
    multiple: true,
    disabled: busy,
  });

  return (
    <div className="space-y-3">
      <div
        {...getRootProps()}
        className={`flex cursor-pointer flex-col items-center justify-center rounded-lg border-2 border-dashed px-6 py-10 text-center transition-colors ${
          isDragActive ? 'border-accent bg-accent/10' : 'border-edge bg-panel hover:border-accent/60'
        }`}
      >
        <input {...getInputProps()} />
        {busy ? (
          <Loader2 className="mb-2 h-8 w-8 animate-spin text-accent" />
        ) : (
          <UploadCloud className="mb-2 h-8 w-8 text-accent" />
        )}
        <p className="text-sm font-medium text-slate-200">
          {isDragActive ? 'Drop the artifact here…' : 'Drag & drop a .lnk or .evtx file, or click to browse'}
        </p>
        <p className="mt-1 text-xs text-slate-400">
          Parsing is 100% client-side. Files never leave your browser. Max 30&nbsp;MB.
        </p>
      </div>
      <div className="flex items-center gap-2 text-xs text-slate-400">
        <FileCheck2 className="h-4 w-4 text-emerald-400" />
        Accepted by content detection: <span className="font-mono text-slate-300">LNK</span> (0x4C000000…),{' '}
        <span className="font-mono text-slate-300">EVTX</span> (ElfFile…)
      </div>
      <p className="flex items-start gap-2 text-xs text-amber-300/80">
        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
        Do not trust file extensions — type is detected from magic bytes only.
      </p>
    </div>
  );
}
