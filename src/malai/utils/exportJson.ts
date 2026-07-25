import type { Finding } from '../parsers/types';

function downloadBlob(content: string, filename: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function exportFindingsJson(findings: Finding[], filename = 'pwndora-findings.json'): void {
  const payload = {
    tool: 'PWNDORA Forensic Artifact Workbench',
    caseId: 'BSCDS26-DILE-01',
    exportedAt: new Date().toISOString(),
    count: findings.length,
    findings,
  };
  downloadBlob(JSON.stringify(payload, null, 2), filename, 'application/json');
}
