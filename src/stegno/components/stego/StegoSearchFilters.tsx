import { useState } from 'react';
import { Search } from 'lucide-react';
import type { StegoReport } from './type-defs';

interface StegoSearchFiltersProps {
  report: StegoReport;
}

export default function StegoSearchFilters({ report }: StegoSearchFiltersProps) {
  const [query, setQuery] = useState('');

  const entropy = report.analysis?.statistical.entropy ?? 0;
  const chiSquare = report.analysis?.statistical.chiSquare ?? 0;
  const riskScore = report.analysis?.riskAssessment.confidenceScore ?? 0;

  const data = [
    { label: 'File Name', value: report.fileName },
    { label: 'File Type', value: report.fileType },
    { label: 'Format', value: report.fileCategory },
    { label: 'Entropy', value: entropy.toFixed(4) },
    { label: 'Chi-Square', value: chiSquare.toFixed(2) },
    { label: 'Risk Score', value: `${riskScore}%` },
    ...report.extractedData.signatures.map((s: { type: string; description: string }) => ({ label: 'Signature', value: `${s.type}: ${s.description}` })),
  ];

  const filtered = data.filter((item) =>
    !query || item.label.toLowerCase().includes(query.toLowerCase()) || item.value.toLowerCase().includes(query.toLowerCase())
  );

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-gray-800 bg-gray-900 p-6">
        <h2 className="text-2xl font-bold mb-4">Search & Filters</h2>
        <div className="relative mb-4">
          <Search className="absolute left-2 top-2 h-4 w-4 text-gray-500" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search report fields..."
            className="w-full rounded border border-gray-700 bg-gray-800 px-3 py-1.5 pl-8 text-xs text-white placeholder:text-gray-500 focus:border-blue-500 focus:outline-none"
          />
        </div>
        <div className="space-y-2">
          {filtered.map((item, idx) => (
            <div key={idx} className="rounded-lg border border-gray-800 bg-gray-800/50 p-3">
              <div className="text-xs text-gray-400">{item.label}</div>
              <div className="text-sm text-white">{item.value}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
