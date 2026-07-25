import { Download, Printer } from 'lucide-react';
import type { StegoReport } from './type-defs';

interface Props {
  report: StegoReport;
}

export default function StegoEvidenceReportGenerator({ report }: Props) {
  const dims = report.dimensions ?? { width: 0, height: 0 };
  const totalPixels = report.totalPixels ?? 0;
  const entropy = report.analysis?.statistical.entropy ?? 0;
  const chiSquare = report.analysis?.statistical.chiSquare ?? 0;
  const riskScore = report.analysis?.riskAssessment.confidenceScore ?? 0;

  const generateMarkdown = () => {
    const lines = [
      '# Steganography Evidence Report',
      '',
      `**File:** ${report.fileName}`,
      `**Generated:** ${new Date().toISOString()}`,
      `**Format:** ${report.fileCategory}`,
      `**Processing Time:** ${report.processingTime.toFixed(2)}ms`,
      '',
      '## File Information',
      '',
      `- **Size:** ${(report.fileSize / 1024).toFixed(2)} KB`,
      `- **Type:** ${report.fileType}`,
      `- **Dimensions:** ${dims.width} × ${dims.height}`,
      `- **Total Pixels:** ${totalPixels.toLocaleString()}`,
      '',
      '## Analysis Summary',
      '',
      `- **Entropy:** ${entropy.toFixed(4)}`,
      `- **Chi-Square:** ${chiSquare.toFixed(2)}`,
      `- **Risk Score:** ${riskScore}%`,
      '',
      '## Extracted Data',
      '',
      `- **Confidence:** ${report.extractedData.confidence}`,
      `- **Signatures:** ${report.extractedData.signatures.map((s) => s.type).join(', ') || 'None'}`,
      '',
      '## Hex Dump',
      '',
      '```',
      report.extractedData.hex.slice(0, 512),
      '```',
      '',
    ];
    return lines.join('\n');
  };

  const handleDownload = () => {
    const md = generateMarkdown();
    const blob = new Blob([md], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `stego-report-${Date.now()}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handlePrint = () => {
    const md = generateMarkdown();
    const win = window.open('', '_blank');
    if (!win) return;
    win.document.write(`<pre style="font-family: monospace; white-space: pre-wrap;">${md.replace(/</g, '&lt;')}</pre>`);
    win.document.close();
    win.print();
  };

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-gray-800 bg-gray-900 p-6">
        <h2 className="text-2xl font-bold mb-4">Evidence Report Generator</h2>
        <div className="flex gap-2 mb-4">
          <button
            type="button"
            onClick={handleDownload}
            className="inline-flex items-center gap-2 rounded border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-white hover:border-blue-500"
          >
            <Download className="h-3.5 w-3.5" /> Download Markdown
          </button>
          <button
            type="button"
            onClick={handlePrint}
            className="inline-flex items-center gap-2 rounded border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-white hover:border-blue-500"
          >
            <Printer className="h-3.5 w-3.5" /> Print Preview
          </button>
        </div>
        <pre className="max-h-[500px] overflow-y-auto whitespace-pre-wrap rounded bg-gray-800/50 p-3 text-xs text-gray-300">
          {generateMarkdown()}
        </pre>
      </div>
    </div>
  );
}
