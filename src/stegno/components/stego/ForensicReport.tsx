import { useState } from 'react';
import { Download, FileJson, FileSpreadsheet, FileText, PenLine } from 'lucide-react';
import type { StegoReport } from './types/StegoReport';

interface ForensicReportProps {
  report: StegoReport;
  onNotesChange?: (notes: string) => void;
}

export default function ForensicReport({ report, onNotesChange }: ForensicReportProps) {
  const [notes, setNotes] = useState(report.analystNotes || '');

  const handleNotesChange = (value: string) => {
    setNotes(value);
    onNotesChange?.(value);
  };

  const exportJson = () => {
    const exportReport = { ...report, analystNotes: notes };
    const blob = new Blob([JSON.stringify(exportReport, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `stego-report-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportCsv = () => {
    const rows = [
      ['Field', 'Value'],
      ['Report ID', report.id],
      ['Timestamp', report.timestamp],
      ['Filename', report.fileName],
      ['File Size', `${report.fileInfo.size} bytes`],
      ['Dimensions', `${report.fileInfo.width}x${report.fileInfo.height}`],
      ['SHA-256', report.hashes.sha256],
      ['SHA-1', report.hashes.sha1],
      ['Suspicion Score', String(report.suspicionScore.score)],
      ['Score Category', report.suspicionScore.category],
      ['Overall Entropy', report.entropy.overall.toFixed(4)],
      ['Entropy Interpretation', report.entropy.interpretation],
      ['Analyst Notes', notes || '(none)'],
    ];

    for (const lsb of report.lsbAnalysis) {
      rows.push([`LSB ${lsb.channel} Zero %`, lsb.zeroPercent.toFixed(2)]);
      rows.push([`LSB ${lsb.channel} One %`, lsb.onePercent.toFixed(2)]);
      rows.push([`LSB ${lsb.channel} Deviation`, lsb.deviation.toFixed(3)]);
    }

    rows.push(['Chi-Square Value', report.chiSquare.chiSquare.toFixed(4)]);
    rows.push(['Chi-Square Probability', report.chiSquare.probability.toFixed(4)]);
    rows.push(['Chi-Square Interpretation', report.chiSquare.interpretation]);

    rows.push(['RS Embedding Rate', `${(report.rsAnalysis.embeddingRate * 100).toFixed(2)}%`]);
    rows.push(['RS Regular Groups', String(report.rsAnalysis.regularGroups)]);
    rows.push(['RS Singular Groups', String(report.rsAnalysis.singularGroups)]);
    rows.push(['RS Unusable Groups', String(report.rsAnalysis.unusableGroups)]);
    rows.push(['RS Estimated Capacity', `${report.rsAnalysis.estimatedCapacity} bytes`]);
    rows.push(['RS Interpretation', report.rsAnalysis.interpretation]);

    for (const obs of report.observations) {
      rows.push([`Observation (${obs.severity})`, obs.message]);
      if (obs.recommendation) {
        rows.push([`Recommendation`, obs.recommendation]);
      }
    }

    const csvContent = rows.map(r => r.map(cell => `"${String(cell).replace(/"/g, '""')}"`).join(',')).join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `stego-report-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportPdf = () => {
    const printWindow = window.open('', '_blank');
    if (!printWindow) return;

    const html = generatePdfHtml(report, notes);
    printWindow.document.write(html);
    printWindow.document.close();
    printWindow.print();
  };

  return (
    <div className="rounded-lg border border-edge bg-panel p-4">
      <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200">
        <Download className="h-4 w-4 text-accent" />
        Forensic Report
      </h3>
      <p className="mb-3 text-xs text-slate-500">
        Export the complete analysis as a forensic artifact. Include case notes and analyst observations.
      </p>

      <div className="mb-4">
        <label className="mb-1 flex items-center gap-2 text-xs font-medium text-slate-400">
          <PenLine className="h-3.5 w-3.5" />
          Analyst Notes
        </label>
        <textarea
          value={notes}
          onChange={(e) => handleNotesChange(e.target.value)}
          placeholder="Enter analyst observations, findings, and recommendations..."
          className="h-32 w-full rounded border border-edge bg-ink p-2 text-xs text-slate-300 placeholder-slate-600 outline-none focus:border-accent/60"
        />
      </div>

      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={exportJson}
          className="flex items-center gap-2 rounded border border-edge bg-ink px-3 py-2 text-xs text-slate-300 transition-colors hover:border-accent/60 hover:text-slate-100"
        >
          <FileJson className="h-4 w-4" />
          Export JSON
        </button>
        <button
          type="button"
          onClick={exportCsv}
          className="flex items-center gap-2 rounded border border-edge bg-ink px-3 py-2 text-xs text-slate-300 transition-colors hover:border-accent/60 hover:text-slate-100"
        >
          <FileSpreadsheet className="h-4 w-4" />
          Export CSV
        </button>
        <button
          type="button"
          onClick={exportPdf}
          className="flex items-center gap-2 rounded border border-edge bg-ink px-3 py-2 text-xs text-slate-300 transition-colors hover:border-accent/60 hover:text-slate-100"
        >
          <FileText className="h-4 w-4" />
          Print / Save PDF
        </button>
      </div>
    </div>
  );
}

function generatePdfHtml(report: StegoReport, notes: string): string {
  return `
<!DOCTYPE html>
<html>
<head>
  <title>Steganography Quick-Check Report</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 800px; margin: 0 auto; padding: 40px; color: #1f2937; }
    h1 { font-size: 24px; border-bottom: 2px solid #38bdf8; padding-bottom: 10px; }
    h2 { font-size: 18px; margin-top: 30px; border-bottom: 1px solid #e5e7eb; padding-bottom: 5px; }
    .meta { background: #f3f4f6; padding: 15px; border-radius: 8px; margin: 15px 0; }
    .warning { background: #fef3c7; border: 1px solid #f59e0b; padding: 10px; border-radius: 6px; margin: 10px 0; }
    table { width: 100%; border-collapse: collapse; margin: 15px 0; }
    th, td { text-align: left; padding: 8px; border-bottom: 1px solid #e5e7eb; font-size: 13px; }
    th { background: #f9fafb; font-weight: 600; }
    .score { font-size: 48px; font-weight: bold; color: #38bdf8; text-align: center; }
    .observation { padding: 8px; margin: 5px 0; border-left: 3px solid #38bdf8; background: #f0f9ff; }
    .code { font-family: monospace; font-size: 11px; background: #f3f4f6; padding: 2px 6px; border-radius: 4px; }
    img { max-width: 100%; height: auto; border: 1px solid #e5e7eb; border-radius: 8px; }
    .notes { background: #fffbeb; border: 1px solid #fbbf24; padding: 15px; border-radius: 8px; margin: 15px 0; white-space: pre-wrap; }
    @media print { body { padding: 20px; } }
  </style>
</head>
<body>
  <h1>Steganography Quick-Check Report</h1>
  <div class="meta">
    <p><strong>Report ID:</strong> ${report.id}</p>
    <p><strong>Generated:</strong> ${new Date(report.timestamp).toLocaleString()}</p>
    <p><strong>Filename:</strong> ${report.fileName}</p>
    <p><strong>Disclaimer:</strong> This is a screening assessment only. Findings are indicators, not definitive proof of steganography.</p>
  </div>

  <h2>Suspicion Score</h2>
  <div class="score">${report.suspicionScore.score}/100</div>
  <p style="text-align: center; font-size: 18px; color: ${report.suspicionScore.category === 'Low' ? '#22c55e' : report.suspicionScore.category === 'Medium' ? '#f59e0b' : '#ef4444'}">
    ${report.suspicionScore.category} Suspicion
  </p>

  <h2>File Information</h2>
  <table>
    <tr><th>Property</th><th>Value</th></tr>
    <tr><td>Filename</td><td>${report.fileInfo.name}</td></tr>
    <tr><td>Extension</td><td>${report.fileInfo.extension.toUpperCase()}</td></tr>
    <tr><td>File Size</td><td>${(report.fileInfo.size / 1024).toFixed(1)} KB</td></tr>
    <tr><td>Dimensions</td><td>${report.fileInfo.width} x ${report.fileInfo.height} px</td></tr>
    <tr><td>Megapixels</td><td>${report.fileInfo.megapixels} MP</td></tr>
    <tr><td>Aspect Ratio</td><td>${report.fileInfo.aspectRatio}</td></tr>
    <tr><td>MIME Type</td><td>${report.fileInfo.mimeType || 'Unknown'}</td></tr>
  </table>

  <h2>Cryptographic Hashes</h2>
  <table>
    <tr><th>Algorithm</th><th>Hash</th></tr>
    <tr><td>SHA-256</td><td class="code">${report.hashes.sha256}</td></tr>
    <tr><td>SHA-1</td><td class="code">${report.hashes.sha1}</td></tr>
  </table>

  <h2>Pixel Statistics</h2>
  <table>
    <tr><th>Metric</th><th>Value</th></tr>
    <tr><td>Total Pixels</td><td>${report.pixelStats.totalPixels.toLocaleString()}</td></tr>
    <tr><td>Average R</td><td>${report.pixelStats.averageR.toFixed(2)}</td></tr>
    <tr><td>Average G</td><td>${report.pixelStats.averageG.toFixed(2)}</td></tr>
    <tr><td>Average B</td><td>${report.pixelStats.averageB.toFixed(2)}</td></tr>
    <tr><td>Min R / Max R</td><td>${report.pixelStats.minR} / ${report.pixelStats.maxR}</td></tr>
    <tr><td>Min G / Max G</td><td>${report.pixelStats.minG} / ${report.pixelStats.maxG}</td></tr>
    <tr><td>Min B / Max B</td><td>${report.pixelStats.minB} / ${report.pixelStats.maxB}</td></tr>
  </table>

  <h2>LSB Analysis</h2>
  <table>
    <tr><th>Channel</th><th>Zero %</th><th>One %</th><th>Deviation</th></tr>
    ${report.lsbAnalysis.map((lsb: { channel: string; zeroPercent: number; onePercent: number; deviation: number }) => `
      <tr>
        <td><strong>${lsb.channel}</strong></td>
        <td>${lsb.zeroPercent.toFixed(2)}%</td>
        <td>${lsb.onePercent.toFixed(2)}%</td>
        <td>${lsb.deviation.toFixed(3)}%</td>
      </tr>
    `).join('')}
  </table>

  <h2>Entropy Analysis</h2>
  <table>
    <tr><th>Channel</th><th>Entropy</th><th>Interpretation</th></tr>
    <tr><td>Overall</td><td>${report.entropy.overall.toFixed(4)}</td><td>${report.entropy.interpretation}</td></tr>
    <tr><td>Red</td><td>${report.entropy.r.toFixed(4)}</td><td>${report.entropy.interpretation}</td></tr>
    <tr><td>Green</td><td>${report.entropy.g.toFixed(4)}</td><td>${report.entropy.interpretation}</td></tr>
    <tr><td>Blue</td><td>${report.entropy.b.toFixed(4)}</td><td>${report.entropy.interpretation}</td></tr>
  </table>

  <h2>Chi-Square Test</h2>
  <table>
    <tr><th>Metric</th><th>Value</th></tr>
    <tr><td>Observed</td><td>${report.chiSquare.observed.toLocaleString()}</td></tr>
    <tr><td>Expected</td><td>${report.chiSquare.expected.toLocaleString()}</td></tr>
    <tr><td>Chi-Square</td><td>${report.chiSquare.chiSquare.toFixed(4)}</td></tr>
    <tr><td>Probability</td><td>${report.chiSquare.probability.toFixed(4)}</td></tr>
    <tr><td>Interpretation</td><td>${report.chiSquare.interpretation}</td></tr>
  </table>

  <h2>RS Analysis</h2>
  <table>
    <tr><th>Metric</th><th>Value</th></tr>
    <tr><td>Embedding Rate</td><td>${(report.rsAnalysis.embeddingRate * 100).toFixed(2)}%</td></tr>
    <tr><td>Regular Groups</td><td>${report.rsAnalysis.regularGroups.toLocaleString()}</td></tr>
    <tr><td>Singular Groups</td><td>${report.rsAnalysis.singularGroups.toLocaleString()}</td></tr>
    <tr><td>Unusable Groups</td><td>${report.rsAnalysis.unusableGroups.toLocaleString()}</td></tr>
    <tr><td>Estimated Capacity</td><td>${report.rsAnalysis.estimatedCapacity} bytes</td></tr>
    <tr><td>Interpretation</td><td>${report.rsAnalysis.interpretation}</td></tr>
  </table>

  <h2>Forensic Observations</h2>
  ${report.observations.map((obs: { severity: string; message: string; recommendation?: string }) => `
    <div class="observation">
      <strong>${obs.severity.toUpperCase()}:</strong> ${obs.message}
      ${obs.recommendation ? `<br><em>Recommendation: ${obs.recommendation}</em>` : ''}
    </div>
  `).join('')}

  ${notes ? `
  <h2>Analyst Notes</h2>
  <div class="notes">${notes.replace(/</g, '&lt;').replace(/>/g, '&gt;')}</div>
  ` : ''}

  <div class="warning">
    <strong>Disclaimer:</strong> This report is generated by a browser-based screening tool. Results are indicators requiring further forensic investigation. This is not a definitive steganography detection.
  </div>

  <footer style="margin-top: 40px; padding-top: 20px; border-top: 1px solid #e5e7eb; text-align: center; color: #9ca3af; font-size: 12px;">
    Generated by Steganography Quick-Check · ${new Date().toISOString()}
  </footer>
</body>
</html>
  `;
}
