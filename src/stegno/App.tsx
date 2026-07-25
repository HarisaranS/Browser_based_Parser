import { useState, useCallback } from 'react';
import ImageSteganographyAnalyzer from './components/stego/ImageSteganographyAnalyzer';
import type { Finding } from './parsers/types';

export default function App() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState('');

  const handleFindings = useCallback((newFindings: Finding[], _fileName: string) => {
    setFindings((prev) => {
      const seen = new Set(prev.map((f) => f.id));
      const deduped = newFindings.filter((f) => !seen.has(f.id));
      return [...prev, ...deduped];
    });
  }, []);

  return (
    <div className="min-h-screen bg-gray-950 text-white font-sans selection:bg-blue-600/30 selection:text-blue-200">
      <ImageSteganographyAnalyzer onFindings={handleFindings} onError={setError} />
      {error && (
        <div className="fixed bottom-4 right-4 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-2 text-sm text-red-300">
          {error}
        </div>
      )}
      {findings.length > 0 && (
        <div className="mx-auto max-w-7xl p-4">
          <div className="rounded-lg border border-edge bg-panel p-4">
            <h2 className="mb-2 text-sm font-semibold text-slate-200">Workbench Findings ({findings.length})</h2>
            <div className="max-h-96 overflow-y-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-edge text-left text-slate-500">
                    <th className="pb-1">Timestamp</th>
                    <th className="pb-1">Artifact</th>
                    <th className="pb-1">Field</th>
                    <th className="pb-1">Value</th>
                    <th className="pb-1">Significance</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((f, i) => (
                    <tr key={f.id || i} className="border-b border-edge/50">
                      <td className="py-1 font-mono text-slate-400">{new Date(f.timestamp).toLocaleTimeString()}</td>
                      <td className="py-1 font-mono text-slate-300">{f.artifactType}</td>
                      <td className="py-1 text-slate-300">{f.field}</td>
                      <td className="py-1 font-mono text-slate-300">{f.value}</td>
                      <td className="py-1 text-slate-400">{f.forensicSignificance}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
