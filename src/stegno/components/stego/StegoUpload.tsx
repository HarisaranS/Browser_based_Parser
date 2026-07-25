import { useCallback, useState, useEffect } from 'react';
import { useDropzone } from 'react-dropzone';
import { UploadCloud, Image as ImageIcon, X, AlertTriangle, Loader2 } from 'lucide-react';

const ACCEPTED_TYPES = {
  'image/png': ['.png'],
  'image/jpeg': ['.jpg', '.jpeg'],
  'image/bmp': ['.bmp'],
  'image/gif': ['.gif'],
  'image/webp': ['.webp'],
};

const MAX_SIZE = 100 * 1024 * 1024;

interface StegoUploadProps {
  onImageLoad: (file: File, imageUrl: string) => void;
  onError: (message: string) => void;
  disabled?: boolean;
}

export default function StegoUpload({ onImageLoad, onError, disabled }: StegoUploadProps) {
  const [preview, setPreview] = useState<string | null>(null);
  const [fileName, setFileName] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [, setPasteSupported] = useState(false);

  useEffect(() => {
    setPasteSupported(typeof navigator !== 'undefined' && !!navigator.clipboard);
  }, []);

  const handleFile = useCallback(
    async (file: File) => {
      onError('');
      setBusy(true);

      try {
        if (file.size > MAX_SIZE) {
          onError(`File exceeds 100 MB limit (${(file.size / 1024 / 1024).toFixed(1)} MB)`);
          setBusy(false);
          return;
        }

        const accepted = Object.keys(ACCEPTED_TYPES);
        if (!accepted.includes(file.type)) {
          onError(`Unsupported file type: ${file.type || 'unknown'}. Accepted: PNG, JPEG, BMP, GIF, WEBP`);
          setBusy(false);
          return;
        }

        const url = URL.createObjectURL(file);
        setPreview(url);
        setFileName(file.name);
        await onImageLoad(file, url);
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        if (!message.includes('Could not establish connection') && !message.includes('Receiving end does not exist')) {
          onError(message);
        }
      } finally {
        setBusy(false);
      }
    },
    [onImageLoad, onError],
  );

  const onDrop = useCallback(
    (accepted: File[]) => {
      if (accepted.length > 0) {
        void handleFile(accepted[0]);
      }
    },
    [handleFile],
  );

  const handlePaste = useCallback(
    async (e: ClipboardEvent) => {
      const items = e.clipboardData?.items;
      if (!items) return;

      for (const item of items) {
        if (item.type.startsWith('image/')) {
          const file = item.getAsFile();
          if (file) {
            void handleFile(file);
          }
          break;
        }
      }
    },
    [handleFile],
  );

  useEffect(() => {
    window.addEventListener('paste', handlePaste);
    return () => window.removeEventListener('paste', handlePaste);
  }, [handlePaste]);

  const clear = useCallback(() => {
    if (preview) URL.revokeObjectURL(preview);
    setPreview(null);
    setFileName(null);
  }, [preview]);

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop,
    accept: ACCEPTED_TYPES,
    multiple: false,
    disabled: busy || disabled,
  });

  return (
    <div className="space-y-3">
      {preview ? (
        <div className="relative overflow-hidden rounded-lg border border-edge bg-panel">
          <div className="flex items-center justify-between border-b border-edge px-3 py-2">
            <div className="flex items-center gap-2">
              <ImageIcon className="h-4 w-4 text-accent" />
              <span className="truncate text-sm font-medium text-slate-200">{fileName}</span>
            </div>
            <button
              type="button"
              onClick={clear}
              className="rounded p-1 text-slate-400 hover:text-slate-200"
              aria-label="Clear image"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <div className="flex items-center justify-center bg-ink p-4">
            <img
              src={preview}
              alt="Preview"
              className="max-h-64 max-w-full rounded object-contain"
            />
          </div>
        </div>
      ) : (
        <div
          {...getRootProps()}
          className={`flex cursor-pointer flex-col items-center justify-center rounded-lg border-2 border-dashed px-6 py-12 text-center transition-colors ${
            isDragActive ? 'border-accent bg-accent/10' : 'border-edge bg-panel hover:border-accent/60'
          }`}
        >
          <input {...getInputProps()} />
          {busy ? (
            <Loader2 className="mb-3 h-8 w-8 animate-spin text-accent" />
          ) : (
            <UploadCloud className="mb-3 h-8 w-8 text-accent" />
          )}
          <p className="text-sm font-medium text-slate-200">
            {isDragActive ? 'Drop image here…' : 'Drag & drop an image, or click to browse'}
          </p>
          <p className="mt-1 text-xs text-slate-400">
            PNG, JPEG, BMP, GIF, WEBP — Max 100 MB
          </p>
          <p className="mt-2 text-[11px] text-slate-500">
            You can also paste an image (Ctrl+V)
          </p>
        </div>
      )}

      <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-300">
        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
        <span>
          This is a <strong>Quick Check / Screening Assessment</strong> only. Results are indicators, not definitive proof of steganography.
        </span>
      </div>
    </div>
  );
}
