import type { Finding } from '../parsers/types';
import { exportFindingsJson } from './exportJson';

function csvEscape(value: string): string {
  if (value == null) return '';
  if (/[",\n]/.test(value)) {
    return '"' + value.replace(/"/g, '""') + '"';
  }
  return value;
}

export function findingsToCsv(findings: Finding[]): string {
  const header = [
    'id',
    'artifactType',
    'sourceFile',
    'timestamp',
    'field',
    'value',
    'forensicSignificance',
    'attackTechnique',
    'analystNote',
  ];
  const rows = findings.map((f) =>
    [
      f.id,
      f.artifactType,
      f.sourceFile,
      f.timestamp,
      f.field,
      f.value,
      f.forensicSignificance,
      f.attackTechnique ?? '',
      f.analystNote ?? '',
    ]
      .map(csvEscape)
      .join(','),
  );
  return [header.join(','), ...rows].join('\n');
}

export function exportFindingsCsv(findings: Finding[], filename = 'pwndora-findings.csv'): void {
  const csv = findingsToCsv(findings);
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export { exportFindingsJson };
