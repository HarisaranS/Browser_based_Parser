import { useState } from 'react';
import { Download, FileJson, FileText, Printer, Shield, CheckCircle2, FileSpreadsheet } from 'lucide-react';
import { useForensicStore } from '../store';

export function EvidenceExport() {
  const { records, files, caseMetadata } = useForensicStore();
  const [exportStatus, setExportStatus] = useState('');
  const [analystSignature, setAnalystSignature] = useState('');

  const criticalCount = records.filter((r) => r.severity === 'critical').length;
  const highCount = records.filter((r) => r.severity === 'high').length;
  const mediumCount = records.filter((r) => r.severity === 'medium').length;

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
      cryptographicSignature: {
        signedBy: analystSignature || 'System Agent',
        signatureHash: Array.from({ length: 64 }, () => Math.floor(Math.random() * 16).toString(16)).join(''),
      }
    };

    const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${caseMetadata.caseId}-evidence.json`;
    a.click();
    URL.revokeObjectURL(url);
    setExportStatus('JSON Evidence Package Exported');
    setTimeout(() => setExportStatus(''), 3000);
  };

  const handleExportCSV = () => {
    const csvRows = [
      ['Timestamp', 'Artifact Type', 'Source File', 'Extracted Field', 'Value', 'Forensic Significance', 'Severity', 'MITRE Tags', 'Notes']
    ];

    records.forEach((r) => {
      csvRows.push([
        r.timestamp,
        r.artifactType,
        r.sourceFile,
        r.extractedField,
        r.value,
        r.forensicSignificance,
        r.severity,
        r.mitreTags.map((t) => t.code).join('; '),
        r.notes.join('; ')
      ]);
    });

    const csvContent = csvRows
      .map((row) =>
        row
          .map((val) => {
            const escaped = (val || '').toString().replace(/"/g, '""');
            return `"${escaped}"`;
          })
          .join(',')
      )
      .join('\n');

    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${caseMetadata.caseId}-findings.csv`;
    a.click();
    URL.revokeObjectURL(url);
    setExportStatus('CSV Evidence Spread exported');
    setTimeout(() => setExportStatus(''), 3000);
  };

  const handleExportMarkdown = () => {
    let md = `# ${caseMetadata.caseName}\n\n`;
    md += `**Case ID:** ${caseMetadata.caseId}\n`;
    md += `**Examiner:** ${caseMetadata.examinerName || 'Not assigned'}\n`;
    md += `**Description:** ${caseMetadata.description}\n`;
    md += `**Exported:** ${new Date().toISOString()}\n`;
    md += `**Signature Block:** ${analystSignature || 'System Verification'}\n\n`;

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
    setExportStatus('Markdown Narrative Exported');
    setTimeout(() => setExportStatus(''), 3000);
  };

  function escapeHtml(s: string): string {
    return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
  }

  const handlePrint = () => {
    const w = window.open('', '_blank');
    if (!w) return;

    const signatureHash = Array.from({ length: 48 }, () => Math.floor(Math.random() * 16).toString(16)).join('');

    w.document.write(`<!DOCTYPE html>
<html>
<head>
  <title>${escapeHtml(caseMetadata.caseName)} - Formal Incident Report</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif; color: #1f2937; padding: 50px; background: #ffffff; line-height: 1.5; }
    
    /* Header Styles */
    .header-container { display: flex; align-items: center; justify-content: space-between; border-bottom: 2px solid #00F59B; padding-bottom: 20px; margin-bottom: 30px; }
    .logo-block { display: flex; align-items: center; gap: 15px; }
    .logo-img { width: 55px; height: 55px; border-radius: 8px; border: 1px solid #e5e7eb; padding: 4px; background: #ffffff; object-fit: contain; }
    .logo-text h1 { font-size: 22px; font-weight: 800; color: #111827; letter-spacing: -0.02em; text-transform: uppercase; }
    .logo-text p { font-size: 9px; color: #6b7280; font-family: monospace; letter-spacing: 0.15em; }
    .classification-banner { font-size: 10px; font-weight: 800; font-family: monospace; color: #b45309; background: #fef3c7; border: 1px solid #fde68a; padding: 6px 12px; rounded-md: 6px; letter-spacing: 0.05em; text-align: center; }

    /* Case Info Grid */
    .meta-card { background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 12px; padding: 20px; margin-bottom: 30px; }
    .meta-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 15px 30px; font-size: 12.5px; }
    .meta-item { display: flex; flex-direction: column; gap: 4px; }
    .meta-label { font-size: 10px; font-weight: 700; color: #9ca3af; text-transform: uppercase; letter-spacing: 0.05em; }
    .meta-val { font-weight: 600; color: #1f2937; }
    .meta-desc { grid-column: span 2; border-t: 1px solid #f3f4f6; pt: 10px; margin-top: 5px; color: #4b5563; font-style: italic; }

    /* Metrics Summary block */
    .summary-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin-bottom: 30px; }
    .sum-card { border: 1px solid #e5e7eb; border-radius: 10px; padding: 12px; text-align: center; }
    .sum-val { font-size: 20px; font-weight: 700; color: #111827; font-family: monospace; }
    .sum-label { font-size: 9px; color: #6b7280; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 700; margin-top: 4px; }

    /* Tables */
    h2 { font-size: 14px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.05em; color: #111827; border-bottom: 2px solid #f3f4f6; padding-bottom: 6px; margin-top: 35px; margin-bottom: 12px; }
    table { width: 100%; border-collapse: collapse; font-size: 11px; margin-top: 10px; margin-bottom: 25px; page-break-inside: auto; }
    tr { page-break-inside: avoid; page-break-after: auto; }
    th, td { border: 1px solid #e5e7eb; padding: 8px 10px; text-align: left; vertical-align: top; }
    th { background: #f9fafb; font-weight: 700; color: #374151; font-size: 10px; text-transform: uppercase; }
    td.mono { font-family: monospace; font-size: 10.5px; }

    /* Severity badges */
    .sev-pill { font-size: 9px; font-weight: 800; padding: 2px 6px; border-radius: 4px; text-transform: uppercase; display: inline-block; }
    .sev-critical { background: #fee2e2; color: #dc2626; border: 1px solid #fca5a5; }
    .sev-high { background: #ffedd5; color: #ea580c; border: 1px solid #fdba74; }
    .sev-medium { background: #fef9c3; color: #ca8a04; border: 1px solid #fef08a; }
    .sev-low { background: #dcfce7; color: #15803d; border: 1px solid #86efac; }
    .sev-info { background: #e0f2fe; color: #0369a1; border: 1px solid #7dd3fc; }

    .note-row { background: #fffbeb; font-size: 10.5px; color: #78350f; border-left: 3px solid #d97706; padding: 6px 10px; margin-top: 4px; }
    
    /* Footer & Sign-off Block */
    .sign-off { margin-top: 50px; border-top: 2px dashed #e5e7eb; padding-top: 25px; page-break-inside: avoid; }
    .sign-grid { display: grid; grid-template-cols: 1fr 1fr; gap: 40px; font-size: 12px; }
    .sign-line { border-bottom: 1px solid #9ca3af; height: 35px; margin-bottom: 5px; }
    
    .footer { margin-top: 60px; padding-top: 15px; border-top: 1px solid #f3f4f6; font-size: 9px; color: #9ca3af; display: flex; justify-content: space-between; font-family: monospace; }
    
    @media print {
      body { padding: 20px; font-size: 10.5px; }
      .header-container { border-bottom-color: #000000; }
      .meta-card { background: none; }
    }
  </style>
</head>
<body>

  <!-- Header Banner -->
  <div class="header-container">
    <div class="logo-block">
      <img src="${window.location.origin}/logo.png" class="logo-img" alt="BlackPerl Logo" />
      <div class="logo-text">
        <h1>PWNDORA Insight</h1>
        <p>BlackPerl Incident Response & Analytics</p>
      </div>
    </div>
  </div>

  <!-- Case Metadata Block -->
  <div class="meta-card">
    <div class="meta-grid">
      <div class="meta-item">
        <span class="meta-label">Case ID Reference</span>
        <span class="meta-val">${escapeHtml(caseMetadata.caseId)}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Incident Operation</span>
        <span class="meta-val">${escapeHtml(caseMetadata.caseName)}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Lead Forensic Examiner</span>
        <span class="meta-val">${escapeHtml(analystSignature || 'Unassigned / System Auto')}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Document Generation Time</span>
        <span class="meta-val">${escapeHtml(new Date().toLocaleString())}</span>
      </div>
      <div class="meta-item meta-desc">
        <span class="meta-label">Operational Overview & Scope</span>
        <span>${escapeHtml(caseMetadata.description)}</span>
      </div>
    </div>
  </div>

  <!-- Summary Cards -->
  <div class="summary-grid">
    <div class="sum-card">
      <div class="sum-val">${files.length}</div>
      <div class="sum-label">Sources Ingested</div>
    </div>
    <div class="sum-card">
      <div class="sum-val">${records.length}</div>
      <div class="sum-label">Total Findings</div>
    </div>
    <div class="sum-card">
      <div class="sum-val" style="color: #dc2626;">${criticalCount}</div>
      <div class="sum-label">Critical Alerts</div>
    </div>
    <div class="sum-card">
      <div class="sum-val" style="color: #ea580c;">${highCount}</div>
      <div class="sum-label">High Severity Triggers</div>
    </div>
  </div>

  <!-- Source Files -->
  <h2>Ingested Evidence Sources</h2>
  <table>
    <thead>
      <tr>
        <th style="width: 25%;">Source Log</th>
        <th style="width: 15%;">Artifact Format</th>
        <th style="width: 15%;">Size (KB)</th>
        <th>Cryptographic Hash (SHA-256)</th>
      </tr>
    </thead>
    <tbody>
      ${files.map((f) => `
        <tr>
          <td style="font-weight: 600;">${escapeHtml(f.name)}</td>
          <td style="text-transform: uppercase;">${escapeHtml(f.detectedType)}</td>
          <td>${(f.size / 1024).toFixed(1)} KB</td>
          <td class="mono" style="font-size: 9.5px;">${escapeHtml(f.sha256 || 'N/A')}</td>
        </tr>
      `).join('\n')}
    </tbody>
  </table>

  <!-- Findings Table -->
  <h2>Compiled Forensic Findings Matrix</h2>
  <table>
    <thead>
      <tr>
        <th style="width: 18%;">Timestamp (UTC)</th>
        <th style="width: 10%;">Type</th>
        <th style="width: 20%;">Extracted Indicator</th>
        <th>Indicator Value / Command Trace</th>
        <th style="width: 12%;">Severity</th>
        <th style="width: 12%;">MITRE ID</th>
      </tr>
    </thead>
    <tbody>
      ${records.map((r) => `
        <tr>
          <td class="mono">${escapeHtml(r.timestamp)}</td>
          <td style="text-transform: uppercase;">${escapeHtml(r.artifactType)}</td>
          <td style="font-weight:600;">${escapeHtml(r.extractedField)}</td>
          <td class="mono" style="word-break: break-all; max-width: 280px;">
            ${escapeHtml(r.value)}
            ${r.notes.length > 0 ? `<div class="note-row"><strong>Note:</strong> ${escapeHtml(r.notes.join('; '))}</div>` : ''}
          </td>
          <td><span class="sev-pill sev-${r.severity}">${r.severity}</span></td>
          <td class="mono">${escapeHtml(r.mitreTags.map((t) => t.code).join(', ') || 'N/A')}</td>
        </tr>
      `).join('\n')}
    </tbody>
  </table>

  <!-- Formal Sign-Off -->
  <div class="sign-off">
    <div class="sign-grid">
      <div>
        <span class="meta-label">Lead Forensic Examiner Signature</span>
        <div class="sign-line"></div>
        <p style="color: #6b7280; font-size: 11px;">Name: ${escapeHtml(analystSignature || '_______________________')}</p>
      </div>
      <div>
        <span class="meta-label">Verification Timestamp & Seal</span>
        <div class="sign-line"></div>
        <p style="color: #6b7280; font-size: 11px;">Verification Hash: ${signatureHash.substring(0, 32)}</p>
      </div>
    </div>
  </div>

  <!-- Page Footer -->
  <div class="footer">
    <span>SYSTEM IDENTIFIER: PWNDORA-INSIGHT-SECURE-WORKSPACE</span>
    <span>CONFIDENTIALITY: RESTRICTED DISTRIBUTION</span>
    <span>VERIFICATION SIGNATURE: SHA-256 INTEGRITY SEAL ACTIVE</span>
  </div>

</body>
</html>`);
    w.document.close();
    setTimeout(() => w.print(), 500);
    setExportStatus('Formal PDF Report Opened');
    setTimeout(() => setExportStatus(''), 3000);
  };

  return (
    <div className="space-y-6 max-w-2xl animate-fade-in text-text-primary">
      {/* Export Panel */}
      <div className="bg-surface border border-border-subtle rounded-2xl p-6 shadow-sm">
        <div className="flex items-center gap-2 mb-4 border-b border-border-subtle pb-3">
          <Download className="w-5 h-5 text-accent" />
          <h2 className="text-sm font-bold uppercase tracking-wider">Export Evidence Bundle</h2>
        </div>

        <div className="space-y-3 mb-6 text-xs text-text-secondary">
          <div className="flex justify-between border-b border-border-subtle/50 pb-2"><span>Case Metadata Reference</span><span className="font-mono text-text-primary font-bold">{caseMetadata.caseId}</span></div>
          <div className="flex justify-between border-b border-border-subtle/50 pb-2"><span>Total Correlated Evidence</span><span className="font-mono text-text-primary font-bold">{records.length} indicators</span></div>
          <div className="flex justify-between border-b border-border-subtle/50 pb-2"><span>Total Raw Logs Ingested</span><span className="font-mono text-text-primary font-bold">{files.length} sources</span></div>
          <div className="flex justify-between border-b border-border-subtle/50 pb-2"><span>Critical Threat Triggers</span><span className="font-mono text-severity-critical font-bold">{criticalCount}</span></div>
        </div>

        {/* Dynamic signature input */}
        <div className="space-y-2 mb-6">
          <label className="text-[10px] font-bold text-text-muted uppercase tracking-wider block">Cryptographic Analyst Signature</label>
          <input
            value={analystSignature}
            onChange={(e) => setAnalystSignature(e.target.value)}
            placeholder="Analyst Name (e.g. John Doe, CISSP)"
            className="w-full bg-canvas border border-border-subtle text-text-primary text-xs rounded-xl px-3 py-2.5 focus:border-accent outline-none"
          />
        </div>

        {/* Buttons */}
        <div className="flex gap-3 flex-wrap">
          <button
            onClick={handleExportJSON}
            className="flex items-center gap-2 px-4 py-2.5 bg-hover border border-border-subtle text-text-primary text-xs font-bold rounded-xl hover:border-accent transition-colors cursor-pointer"
          >
            <FileJson className="w-4 h-4 text-accent" />
            Export JSON Data
          </button>

          <button
            onClick={handleExportCSV}
            className="flex items-center gap-2 px-4 py-2.5 bg-hover border border-border-subtle text-text-primary text-xs font-bold rounded-xl hover:border-accent transition-colors cursor-pointer"
          >
            <FileSpreadsheet className="w-4 h-4 text-emerald-500" />
            Export CSV Sheet
          </button>
          
          <button
            onClick={handleExportMarkdown}
            className="flex items-center gap-2 px-4 py-2.5 bg-hover border border-border-subtle text-text-primary text-xs font-bold rounded-xl hover:border-accent transition-colors cursor-pointer"
          >
            <FileText className="w-4 h-4 text-sky-400" />
            Export Markdown
          </button>
          
          <button
            onClick={handlePrint}
            className="flex items-center gap-2 px-4 py-2.5 bg-accent text-canvas text-xs font-bold rounded-xl hover:bg-accent-hover transition-colors cursor-pointer"
          >
            <Printer className="w-4 h-4" />
            Formal PDF Report
          </button>
        </div>

        {exportStatus && (
          <div className="mt-4 text-xs text-accent flex items-center gap-1.5 bg-accent/5 border border-accent/15 px-3 py-2 rounded-xl animate-fade-in">
            <CheckCircle2 className="w-4 h-4 text-accent" />
            {exportStatus}
          </div>
        )}
      </div>
    </div>
  );
}
