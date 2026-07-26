import { useCallback, useState } from 'react';
import { ScanSearch } from 'lucide-react';
import ImageSteganographyAnalyzer from '../stegno/components/stego/ImageSteganographyAnalyzer';
import type { Finding } from '../stegno/parsers/types';
import { useForensicStore } from '../store';
import type { ForensicFinding, MitreTag } from '../types';

function toForensicFinding(f: Finding): ForensicFinding {
  const mitreTags: MitreTag[] = f.attackTechnique
    ? [{ code: f.attackTechnique, name: f.attackTechnique, confidence: 0.6 }]
    : [];

  return {
    id: f.id,
    timestamp: f.timestamp,
    artifactType: 'image',
    sourceFile: f.sourceFile,
    extractedField: f.field,
    value: f.value,
    forensicSignificance: f.forensicSignificance,
    severity: 'info',
    notes: f.analystNote ? [f.analystNote] : [],
    mitreTags,
    highlightedEntity: null,
  };
}

export function Steganography() {
  const addRecords = useForensicStore((s) => s.addRecords);
  const records = useForensicStore((s) => s.records);
  const [error, setError] = useState('');

  const handleFindings = useCallback(
    (newFindings: Finding[]) => {
      const existingIds = new Set(records.map((r) => r.id));
      const deduped = newFindings.filter((f) => !existingIds.has(f.id));
      if (deduped.length > 0) {
        addRecords(deduped.map(toForensicFinding));
      }
    },
    [addRecords, records],
  );

  return (
    <div className="space-y-6 animate-fade-in text-text-primary">
      <section className="relative rounded-2xl border border-border-subtle bg-surface p-6 overflow-hidden shadow-sm">
        <div className="absolute top-0 right-0 w-64 h-64 bg-accent/5 rounded-full filter blur-3xl pointer-events-none" />
        <div className="relative z-10 flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="rounded-xl border border-accent/20 bg-accent/10 p-2.5">
              <ScanSearch className="h-5 w-5 text-accent" />
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-wide text-text-primary">Steganography Analysis</h1>
              <p className="mt-1 max-w-2xl text-xs text-text-muted leading-relaxed">
                Format-aware image steganalysis — LSB, entropy, metadata, and risk assessment.
                Findings are pushed into the case Findings Matrix automatically.
              </p>
            </div>
          </div>
        </div>
      </section>

      <ImageSteganographyAnalyzer onFindings={handleFindings} onError={setError} />

      {error && (
        <div className="fixed bottom-4 right-4 z-50 rounded-xl border border-severity-critical/40 bg-surface px-4 py-2 text-sm text-severity-critical shadow-lg">
          {error}
        </div>
      )}
    </div>
  );
}
