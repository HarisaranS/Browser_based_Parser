import { useState } from 'react';
import { Hash, Copy, Check } from 'lucide-react';

interface HashPanelProps {
  hashes: {
    sha256: string;
    sha1: string;
    md5?: string;
  };
}

export default function HashPanel({ hashes }: HashPanelProps) {
  const [copied, setCopied] = useState<string | null>(null);

  const copyToClipboard = async (hash: string, type: string) => {
    try {
      await navigator.clipboard.writeText(hash);
      setCopied(type);
      setTimeout(() => setCopied(null), 2000);
    } catch {
      // silently fail
    }
  };

  const HashRow = ({ label, value, type }: { label: string; value: string; type: string }) => (
    <div className="flex items-center gap-2 rounded bg-ink/50 p-2">
      <span className="w-16 shrink-0 text-[11px] font-medium text-slate-400">{label}</span>
      <code className="flex-1 break-all font-mono text-[11px] text-emerald-300">{value}</code>
      <button
        type="button"
        onClick={() => copyToClipboard(value, type)}
        className="shrink-0 rounded p-1 text-slate-500 hover:text-slate-300"
        aria-label={`Copy ${label} hash`}
      >
        {copied === type ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
      </button>
    </div>
  );

  return (
    <div className="rounded-lg border border-edge bg-panel p-4">
      <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200">
        <Hash className="h-4 w-4 text-accent" />
        Cryptographic Hashes
      </h3>
      <div className="space-y-2">
        <HashRow label="SHA-256" value={hashes.sha256} type="sha256" />
        <HashRow label="SHA-1" value={hashes.sha1} type="sha1" />
        {hashes.md5 && <HashRow label="MD5" value={hashes.md5} type="md5" />}
      </div>
    </div>
  );
}
