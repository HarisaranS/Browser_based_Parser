import { useState } from 'react';
import { Download, FileJson, FileText, Printer, Shield } from 'lucide-react';
import { useForensicStore } from '../store';

export function EvidenceExport() {
  const { records, files, caseMetadata } = useForensicStore();
  const [exportStatus, setExportStatus] = useState('');

  const criticalCount = records.filter((r) => r.severity === 'critical').length;
  const highCount = records.filter((r) => r.severity === 'high').length;

  const handleExportJSON = () => {
    const exportData = {
      caseMetadata,
      exportedAt: new Date().toISOString(),
      sourceFiles: files.map((f) => ({
        name: f.name,
        sha256: f.sha256,
        detectedType: f.detectedType,
        sizeBytes: f.size,
        recordCount: f.recordCount,
      })),
      summary: {
        totalRecords: records.length,
        criticalFindings: criticalCount,
        highFindings: highCount,
      },
      records: records.map((r) => ({
        id: r.id,
        timestamp: r.timestamp,
        artifactType: r.artifactType,
        sourceFile: r.sourceFile,
        extractedField: r.extractedField,
        value: r.value,
        forensicSignificance: r.forensicSignificance,
        severity: r.severity,
        mitreTags: r.mitreTags,
        notes: r.notes,
      })),
    };

    const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${caseMetadata.caseId}-evidence.json`;
    a.click();
    URL.revokeObjectURL(url);
    setExportStatus('JSON exported');
    setTimeout(() => setExportStatus(''), 2000);
  };

  const handleExportMarkdown = () => {
    let md = `# ${caseMetadata.caseName}\n\n`;
    md += `**Case ID:** ${caseMetadata.caseId}\n`;
    md += `**Examiner:** ${caseMetadata.examinerName || 'Not assigned'}\n`;
    md += `**Description:** ${caseMetadata.description}\n`;
    md += `**Exported:** ${new Date().toISOString()}\n\n`;

    md += `## Source Files\n\n`;
    files.forEach((f) => {
      md += `- **${f.name}** (${f.detectedType}, ${(f.size / 1024).toFixed(1)}KB)\n`;
      md += `  SHA-256: \`${f.sha256 || 'N/A'}\`\n`;
    });

    md += `\n## Findings (${records.length})\n\n`;
    records.forEach((r) => {
      md += `### ${r.extractedField}\n`;
      md += `- **Type:** ${r.artifactType}\n`;
      md += `- **Severity:** ${r.severity}\n`;
      md += `- **Value:** ${r.value}\n`;
      md += `- **Significance:** ${r.forensicSignificance}\n`;
      md += `- **Source:** ${r.sourceFile}\n`;
      md += `- **Timestamp:** ${r.timestamp}\n`;
      if (r.mitreTags.length > 0) {
        md += `- **MITRE:** ${r.mitreTags.map((t) => `${t.code} (${t.name})`).join(', ')}\n`;
      }
      if (r.notes.length > 0) {
        md += `- **Notes:** ${r.notes.join('; ')}\n`;
      }
      md += '\n';
    });

    const blob = new Blob([md], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${caseMetadata.caseId}-evidence.md`;
    a.click();
    URL.revokeObjectURL(url);
    setExportStatus('Markdown exported');
    setTimeout(() => setExportStatus(''), 2000);
  };

function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}

const handlePrint = () => {
    const w = window.open('', '_blank', 'noopener');
    if (!w) return;

    w.document.write(`<!DOCTYPE html>
<html><head><title>${escapeHtml(caseMetadata.caseName)} - Evidence Report</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: 'Segoe UI', sans-serif; color: #1a1a1a; padding: 40px; max-width: 900px; margin: 0 auto; }
  h1 { font-size: 22px; margin-bottom: 8px; }
  h2 { font-size: 16px; margin-top: 24px; margin-bottom: 8px; border-bottom: 1px solid #e5e5e5; padding-bottom: 4px; }
  h3 { font-size: 14px; margin-top: 16px; margin-bottom: 4px; }
  .meta { color: #555; font-size: 13px; margin-bottom: 16px; }
  .meta strong { color: #111; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
  th, td { border: 1px solid #ddd; padding: 6px 8px; text-align: left; }
  th { background: #f5f5f5; font-weight: 600; }
  .severity-critical { color: #dc2626; font-weight: 700; }
  .severity-high { color: #ea580c; font-weight: 700; }
  .severity-medium { color: #ca8a04; font-weight: 700; }
  .severity-low { color: #16a34a; }
  .severity-info { color: #0284c7; }
  .note { background: #fffde7; padding: 4px 6px; font-size: 11px; margin-top: 4px; border-left: 2px solid #f59e0b; }
  .footer { margin-top: 32px; padding-top: 8px; border-top: 1px solid #ddd; font-size: 11px; color: #888; }
  @media print { body { padding: 20px; } }
</style></head><body>
<h1>${escapeHtml(caseMetadata.caseName)}</h1>
<div class="meta">
  <strong>Case ID:</strong> ${escapeHtml(caseMetadata.caseId)} &nbsp;&middot;&nbsp;
  <strong>Examiner:</strong> ${escapeHtml(caseMetadata.examinerName || 'Not assigned')} &nbsp;&middot;&nbsp;
  <strong>Generated:</strong> ${escapeHtml(new Date().toLocaleString())}
</div>
<p class="meta">${escapeHtml(caseMetadata.description)}</p>

<h2>Source Files (${files.length})</h2>
<table>
<tr><th>File</th><th>Type</th><th>Size</th><th>SHA-256</th></tr>
${files.map((f) => `<tr><td>${escapeHtml(f.name)}</td><td>${escapeHtml(f.detectedType)}</td><td>${(f.size / 1024).toFixed(1)}KB</td><td style="font-family:monospace;font-size:10px;">${escapeHtml(f.sha256 || 'N/A')}</td></tr>`).join('\n')}
</table>

<h2>Findings (${records.length})</h2>
<table>
<tr><th>Time</th><th>Type</th><th>Field</th><th>Value</th><th>Severity</th><th>MITRE</th></tr>
${records.map((r) => `<tr>
  <td style="white-space:nowrap">${escapeHtml(r.timestamp)}</td>
  <td>${escapeHtml(r.artifactType)}</td>
  <td>${escapeHtml(r.extractedField)}</td>
  <td style="max-width:300px;word-break:break-all;font-family:monospace;font-size:11px;">${escapeHtml(r.value)}</td>
  <td class="severity-${r.severity}">${r.severity.toUpperCase()}</td>
  <td style="font-family:monospace;font-size:10px;">${escapeHtml(r.mitreTags.map((t) => t.code).join(', '))}</td>
</tr>
${r.notes.length > 0 ? `<tr><td colspan="6"><div class="note"><strong>Analyst Note:</strong> ${escapeHtml(r.notes.join('; '))}</div></td></tr>` : ''}`).join('\n')}
</table>

<div class="footer">
  ZERO-EXFILTRATION: All parsing performed client-side. No artifacts transmitted. Report generated by PWNDORA Insight.
</div>
</body></html>`);
    w.document.close();
    setTimeout(() => w.print(), 500);
    setExportStatus('Print dialog opened');
    setTimeout(() => setExportStatus(''), 2000);
  };

  return (
    <div className="space-y-5 max-w-2xl">
      <div className="bg-[#15171C] border border-[#2A2E38] rounded p-5">
        <div className="flex items-center gap-2 mb-4">
          <Download className="w-4 h-4 text-[#00E676]" />
          <h2 className="text-sm font-medium text-[#F0F2F5]">Export Evidence Package</h2>
        </div>

        <div className="space-y-2 mb-5 text-xs text-[#9CA3AF]">
          <div className="flex justify-between"><span>Case ID</span><span className="font-mono text-[#F0F2F5]">{caseMetadata.caseId}</span></div>
          <div className="flex justify-between"><span>Total Records</span><span className="font-mono text-[#F0F2F5]">{records.length}</span></div>
          <div className="flex justify-between"><span>Source Files</span><span className="font-mono text-[#F0F2F5]">{files.length}</span></div>
          <div className="flex justify-between"><span>Critical Findings</span><span className="font-mono text-rose-500">{criticalCount}</span></div>
        </div>

        <div className="flex gap-3">
          <button
            onClick={handleExportJSON}
            className="flex items-center gap-2 px-4 py-2.5 bg-[#00E676] text-black text-sm font-medium rounded hover:bg-[#00C964] transition-colors"
          >
            <FileJson className="w-4 h-4" />
            Export JSON
          </button>
          <button
            onClick={handleExportMarkdown}
            className="flex items-center gap-2 px-4 py-2.5 bg-[#232730] border border-[#2A2E38] text-[#F0F2F5] text-sm rounded hover:bg-[#2A2E38] transition-colors"
          >
            <FileText className="w-4 h-4" />
            Export Markdown
          </button>
          <button
            onClick={handlePrint}
            className="flex items-center gap-2 px-4 py-2.5 bg-[#232730] border border-[#2A2E38] text-[#F0F2F5] text-sm rounded hover:bg-[#2A2E38] transition-colors"
          >
            <Printer className="w-4 h-4" />
            Print Report
          </button>
        </div>

        {exportStatus && (
          <div className="mt-3 text-xs text-[#00E676] flex items-center gap-1.5">
            <Shield className="w-3 h-3" />
            {exportStatus}
          </div>
        )}
      </div>

      <div className="bg-[#15171C] border border-[#2A2E38] rounded p-4">
        <div className="flex items-start gap-2">
          <Shield className="w-4 h-4 text-[#00E676] mt-0.5 shrink-0" />
          <p className="text-xs text-[#9CA3AF] leading-relaxed">
            All exports include SHA-256 hashes of source files and case metadata for chain of custody.
            This report was generated entirely client-side with zero network transmission of forensic artifacts.
          </p>
        </div>
      </div>
    </div>
  );
}
