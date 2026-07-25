import { Shield, Copy } from 'lucide-react';
import type { StegoReport } from './type-defs';

interface StegoIOCExtractionProps {
  report: StegoReport;
}

export default function StegoIOCExtraction({ report }: StegoIOCExtractionProps) {
  const hex = report.extractedData.hex;
  const extractedText = report.extractedData.text || '';
  const fullTextToScan = hex + ' ' + extractedText;

  const ipRegex = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
  const domainRegex = /\b[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
  const hashRegex = /\b[A-Fa-f0-9]{32,64}\b/g;

  const extract = (text: string, regex: RegExp): string[] => {
    const matches = text.match(regex) ?? [];
    return [...new Set(matches.map((m) => m.replace(/[.,;:]+$/, '')))];
  };

  const ips = extract(fullTextToScan, ipRegex);
  const domains = extract(fullTextToScan, domainRegex).filter(d => !d.toLowerCase().includes('schema') && !d.toLowerCase().includes('w3.org') && !d.toLowerCase().includes('openxml'));
  const hashes = extract(fullTextToScan, hashRegex);

  const groups = [
    { label: 'IP Addresses', items: ips },
    { label: 'Domains', items: domains },
    { label: 'Hashes', items: hashes },
  ].filter((g) => g.items.length > 0);

  const handleCopy = (text: string) => {
    navigator.clipboard.writeText(text);
  };

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-gray-800 bg-gray-900 p-6">
        <h2 className="text-2xl font-bold mb-4">IOC Extraction</h2>
        {groups.length === 0 ? (
          <div className="text-sm text-gray-500">No IOCs detected in extracted data.</div>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {groups.map((group) => (
              <div key={group.label} className="rounded-lg border border-gray-800 bg-gray-800/50 p-4">
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                  <Shield className="h-4 w-4 text-blue-400" />
                  {group.label}
                  <span className="ml-auto text-xs text-gray-500">{group.items.length}</span>
                </div>
                <div className="mt-2 space-y-1 max-h-48 overflow-y-auto">
                  {group.items.map((item, idx) => (
                    <div key={idx} className="flex items-center justify-between rounded bg-gray-900/50 px-2 py-1 text-xs">
                      <span className="truncate font-mono text-gray-300">{item}</span>
                      <button type="button" onClick={() => handleCopy(item)} className="ml-2 text-gray-500 hover:text-blue-400">
                        <Copy className="h-3 w-3" />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
