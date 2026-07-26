import type { ForensicFinding, MitreTag } from '../types';
import { MITRE_TECHNIQUES } from '../data/mitre';

export async function calculateSHA256(file: File): Promise<string> {
  const buffer = await file.arrayBuffer();
  const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function calculateShannonEntropy(buffer: ArrayBuffer): number {
  const bytes = new Uint8Array(buffer);
  if (bytes.length === 0) return 0;
  const freq = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) freq[bytes[i]]++;
  let entropy = 0;
  const len = bytes.length;
  for (let i = 0; i < 256; i++) {
    if (freq[i] > 0) {
      const p = freq[i] / len;
      entropy -= p * Math.log2(p);
    }
  }
  return entropy;
}

export function readMagicBytes(buffer: ArrayBuffer): string {
  if (buffer.byteLength < 8) return 'Unknown';
  const bytes = new Uint8Array(buffer, 0, 8);
  const hex = Array.from(bytes).map((b) => b.toString(16).padStart(2, '0').toUpperCase()).join(' ');

  if (bytes[0] === 0x4C && bytes[1] === 0x00 && bytes[2] === 0x00 && bytes[3] === 0x00) return `LNK [${hex}]`;
  if (bytes[0] === 0x52 && bytes[1] === 0x45 && bytes[2] === 0x47 && bytes[3] === 0x46) return `REGF [${hex}]`;
  if (bytes[0] === 0x45 && bytes[1] === 0x6C && bytes[2] === 0x66 && bytes[3] === 0x46) return `EVTX [${hex}]`;
  if (bytes[0] === 0x53 && bytes[1] === 0x43 && bytes[2] === 0x43 && bytes[3] === 0x41) return `Prefetch [${hex}]`;
  if (bytes[0] === 0x4D && bytes[1] === 0x41 && bytes[2] === 0x4D) return `MAM-Prefetch [${hex}]`;
  if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4E && bytes[3] === 0x47) return `PNG [${hex}]`;
  if (bytes[0] === 0xFF && bytes[1] === 0xD8 && bytes[2] === 0xFF) return `JPEG [${hex}]`;
  if (bytes[0] === 0x42 && bytes[1] === 0x4D) return `BMP [${hex}]`;
  return `[${hex}]`;
}

interface MitreHeuristic {
  pattern: RegExp;
  code: string;
  name: string;
  confidence: number;
}

const MITRE_HEURISTICS: MitreHeuristic[] = [
  { pattern: /powershell\s+(-e|-enc|encodedcommand)/i, code: 'T1059.001', name: 'PowerShell', confidence: 0.92 },
  { pattern: /schtasks|scheduled\s*task/i, code: 'T1053.005', name: 'Scheduled Task', confidence: 0.88 },
  { pattern: /\\\\.*\\.*\$|[Ss]hare.*creat|net\s+share/i, code: 'T1021.002', name: 'SMB/Windows Admin Shares', confidence: 0.80 },
  { pattern: /HKLM\\\\.*\\\\Run|HKCU\\\\.*\\\\Run|CurrentVersion\\\\Run/i, code: 'T1547.001', name: 'Registry Run Keys', confidence: 0.95 },
  { pattern: /sc\.exe\s+create|New-Service|sc\s+create/i, code: 'T1543.003', name: 'Windows Service', confidence: 0.90 },
  { pattern: /cmd\.exe\s+\/c.*\|.*cmd|cmd\.exe.*\/k/i, code: 'T1059.003', name: 'Windows Command Shell', confidence: 0.70 },
  { pattern: /rundll32|regsvr32|mshta/i, code: 'T1218.011', name: 'Signed Binary Proxy Execution', confidence: 0.85 },
  { pattern: /mimikatz|sekurlsa|kerberos::list/i, code: 'T1003.001', name: 'LSASS Memory Dump', confidence: 0.98 },
  { pattern: /logon\s*type.*10|remoteinteractive|TermService/i, code: 'T1021.001', name: 'Remote Desktop Protocol', confidence: 0.88 },
  { pattern: /base64|FromBase64String|\-enc\s+[A-Za-z0-9+/=]{20,}/i, code: 'T1027', name: 'Obfuscated Files', confidence: 0.82 },
];

export function applyMitreHeuristics(records: ForensicFinding[]): ForensicFinding[] {
  return records.map((record) => {
    const tags: MitreTag[] = [...record.mitreTags];
    const searchText = `${record.extractedField} ${record.value} ${record.forensicSignificance} ${(record.raw || '').substring(0, 2000)}`;

    for (const h of MITRE_HEURISTICS) {
      if (h.pattern.test(searchText)) {
        const exists = tags.some((t) => t.code === h.code);
        if (!exists) {
          tags.push({ code: h.code, name: h.name, confidence: h.confidence });
        }
      }
    }

    return { ...record, mitreTags: tags };
  });
}

export function groupByHour(records: ForensicFinding[]): Map<string, ForensicFinding[]> {
  const groups = new Map<string, ForensicFinding[]>();
  const sorted = [...records].sort((a, b) => a.timestamp.localeCompare(b.timestamp));

  for (const r of sorted) {
    try {
      const d = new Date(r.timestamp);
      const hourKey = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')} ${String(d.getHours()).padStart(2, '0')}:00`;
      const existing = groups.get(hourKey) || [];
      existing.push(r);
      groups.set(hourKey, existing);
    } catch {
      const key = r.timestamp.substring(0, 13) + ':00';
      const existing = groups.get(key) || [];
      existing.push(r);
      groups.set(key, existing);
    }
  }
  return groups;
}

export function extractEntities(records: ForensicFinding[]): Map<string, { type: string; value: string; count: number; findingIds: Set<string> }> {
  const entityMap = new Map<string, { type: string; value: string; count: number; findingIds: Set<string> }>();

  const ipRegex = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
  const processRegex = /\b\w+\.(exe|dll|bat|cmd|ps1|vbs|js|hta|msi)\b/gi;
  const pathRegex = /[A-Z]:\\[^\s"<>|]+/g;
  const hostnameRegex = /\b[A-Z][A-Z0-9_-]{6,15}\b/g;

  for (const record of records) {
    const text = `${record.value} ${record.raw || ''}`;

    for (const match of text.match(ipRegex) || []) {
      if (match === '0.0.0.0' || match === '255.255.255.255') continue;
      const key = `ip:${match}`;
      const existing = entityMap.get(key) || { type: 'ip', value: match, count: 0, findingIds: new Set() };
      existing.count++;
      existing.findingIds.add(record.id);
      entityMap.set(key, existing);
    }

    for (const match of text.match(processRegex) || []) {
      const lower = match.toLowerCase();
      const key = `process:${lower}`;
      const existing = entityMap.get(key) || { type: 'process', value: lower, count: 0, findingIds: new Set() };
      existing.count++;
      existing.findingIds.add(record.id);
      entityMap.set(key, existing);
    }

    for (const match of text.match(pathRegex) || []) {
      const key = `filepath:${match}`;
      const existing = entityMap.get(key) || { type: 'filepath', value: match, count: 0, findingIds: new Set() };
      existing.count++;
      existing.findingIds.add(record.id);
      entityMap.set(key, existing);
    }

    if (record.artifactType === 'evtx') {
      for (const match of text.match(hostnameRegex) || []) {
        if (match.length < 8 || match === match.toLowerCase()) continue;
        const key = `hostname:${match}`;
        const existing = entityMap.get(key) || { type: 'hostname', value: match, count: 0, findingIds: new Set() };
        existing.count++;
        existing.findingIds.add(record.id);
        entityMap.set(key, existing);
      }
    }
  }

  return entityMap;
}

export function groupByDate(records: ForensicFinding[]): Map<string, ForensicFinding[]> {
  const groups = new Map<string, ForensicFinding[]>();
  const sorted = [...records].sort((a, b) => a.timestamp.localeCompare(b.timestamp));

  for (const r of sorted) {
    try {
      const d = new Date(r.timestamp);
      const dateKey = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
      const existing = groups.get(dateKey) || [];
      existing.push(r);
      groups.set(dateKey, existing);
    } catch {
      const key = r.timestamp.substring(0, 10);
      const existing = groups.get(key) || [];
      existing.push(r);
      groups.set(key, existing);
    }
  }
  return groups;
}

/** Normalize a MITRE technique ID (accepts "T1059", "t1059", "1059", "T1059.001"). */
export function normalizeMitreCode(raw: string): string | null {
  let code = raw.trim().toUpperCase().replace(/\s+/g, '');
  if (/^\d{4}(\.\d{3})?$/.test(code)) code = `T${code}`;
  if (!/^T\d{4}(\.\d{3})?$/.test(code)) return null;
  return code;
}

export function lookupMitreName(code: string, fallback = ''): string {
  const fromCatalog = MITRE_TECHNIQUES.find((t) => t.id === code);
  if (fromCatalog) return fromCatalog.name;
  const known = MITRE_HEURISTICS.find((h) => h.code === code);
  if (known) return known.name;
  return fallback.trim() || code;
}
