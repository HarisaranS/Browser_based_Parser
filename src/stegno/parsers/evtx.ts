import { filetimeToISOString } from './filetime.ts';
import type { Finding } from './types';

const FILE_HEADER_SIZE = 4096;
const FILE_SIGNATURE = [0x45, 0x6c, 0x66, 0x46, 0x69, 0x6c, 0x65, 0x00]; // "ElfFile\0"
const CHUNK_SIZE = 65536;
const CHUNK_SIGNATURE = [0x45, 0x6c, 0x66, 0x43, 0x68, 0x6e, 0x6b, 0x00]; // "ElfChnk\0"
const CHUNK_HEADER_SIZE = 512;
const EVENT_RECORD_SIGNATURE = 0x00002a2a; // stored little-endian as bytes 2A 2A 00 00

const MAX_RECORDS = 100000;
const MAX_FINDINGS = 40000;

// ---------------------------------------------------------------------------
// Auto-classification metadata. The parser extracts EventID/EventData generically
// from the EVTX binary-XML fragment, then classifies using this table. Unknown
// IDs still surface (EventID + Provider + every EventData field) so no evidence
// is silently dropped.
// ---------------------------------------------------------------------------
interface EventMeta {
  significance: string;
  category?: string;
  order?: string[];
  techniqueId?: string; // auto-assigned MITRE ATT&CK technique
}

const EVENT_META: Record<number, EventMeta> = {
  // --- Microsoft-Windows-Security-Auditing (Security.evtx) ---
   4624: {
      significance:
        'Successful logon — establishes access; review LogonType to distinguish interactive vs. network vs. RDP access.',
      category: 'Logon',
      order: ['TargetUserName', 'TargetUserSid', 'WorkstationName', 'IpAddress', 'LogonType', 'LogonProcessName'],
      techniqueId: 'T1078',
    },
    4625: {
      significance: 'Failed logon attempt — repeated occurrences indicate brute-force or password-spray activity.',
      category: 'Logon',
      order: ['TargetUserName', 'WorkstationName', 'IpAddress', 'LogonType', 'SubStatus', 'FailureReason'],
      techniqueId: 'T1110',
    },
    4634: { significance: 'Logoff — ends an authenticated session; pair with 4624 to measure session duration.' },
    4648: { significance: 'Logon with explicit credentials — common for lateral movement / runas-style execution.', techniqueId: 'T1078' },
    4672: { significance: 'Special privileges assigned — often seen with service accounts and admin use.' },
    4688: {
      significance:
        'Process creation — primary artifact for detecting execution of malicious or living-off-the-land binaries.',
      category: 'Execution',
      order: ['NewProcessName', 'CommandLine', 'ParentProcessName', 'CreatorSubjectUserName', 'ProcessId'],
      techniqueId: 'T1059.003',
    },
    4689: { significance: 'Process terminated — useful to bound process lifetime when correlating with 4688.' },
    4697: { significance: 'Service installed via SCM — review ImagePath for suspicious binaries (persistence).', techniqueId: 'T1543.003' },
    4698: { significance: 'Scheduled task created — common persistence mechanism used to survive reboot.', category: 'Persistence', techniqueId: 'T1053.005' },
    4699: { significance: 'Scheduled task deleted — may indicate cleanup of attacker persistence.' },
    4720: {
      significance: 'User account created — often follows initial compromise as attackers establish backdoor accounts.',
      category: 'Persistence',
      techniqueId: 'T1136.001',
    },
    4722: { significance: 'User account enabled — may indicate reactivation of a dormant backdoor account.' },
    4724: { significance: 'Password reset attempted on another account — privilege escalation / takeover indicator.' },
    4728: { significance: 'Member added to a privileged (security-enabled) global group (e.g., Domain Admins).' },
    4732: { significance: 'Member added to a privileged (security-enabled) local group (e.g., Administrators).' },
    4738: { significance: 'User account changed — review modified attributes for backdoor configuration.' },
    4740: { significance: 'User account locked out — can indicate targeted password-spray against a specific account.' },
  4768: { significance: 'Kerberos TGT requested (AS-REQ) — baseline for AS-REP roasting / golden-ticket analysis.', techniqueId: 'T1558' },
  4769: { significance: 'Kerberos service ticket requested (TGS-REQ) — relevance to kerberoasting.', techniqueId: 'T1558.003' },
  4771: { significance: 'Kerberos pre-auth failed — password-spray / AS-REP roasting indicator.', techniqueId: 'T1110' },
  4776: { significance: 'Credential validation (NTLM) — correlates with lateral movement and spray attempts.', techniqueId: 'T1078' },
  4781: { significance: 'Account name changed — may be used to hide an account.' },
  4798: { significance: 'Enumerated local security authority (LSA) — account enumeration activity.' },
  4799: { significance: 'Enumerated a security-enabled local group — account/group enumeration activity.' },
  5140: { significance: 'Network share object accessed — relevant to SMB-based lateral movement / exfiltration.' },
  5145: { significance: 'Network share object checked — detail on file access over SMB shares.' },
  7045: {
    significance: 'Service installed — persistence/lateral-movement vector; inspect ImagePath for suspicious binaries.',
    category: 'Persistence',
  },

  // --- Sysmon (Microsoft-Windows-Sysmon/Operational) ---
  1: { significance: 'Sysmon process creation — Image, CommandLine, ParentImage reveal executed binaries (T1059/T1053).', category: 'Execution', techniqueId: 'T1059.003' },
  2: { significance: 'Sysmon process changed a file creation time — timestomping indicator (T1070.006).', category: 'Defense Evasion', techniqueId: 'T1099' },
  3: { significance: 'Sysmon network connection — Source/Destination IP:Port expose C2 and exfil channels (T1043/T1571).', category: 'Network', techniqueId: 'T1043' },
  4: { significance: 'Sysmon service state changed (start/stop) — indicates configuration or service tampering.' },
  5: { significance: 'Sysmon process terminated — bounds process lifetime; pair with Event ID 1.' },
  6: { significance: 'Sysmon driver loaded — review ImageLoaded for unsigned/rootkit drivers.' },
  7: { significance: 'Sysmon image (DLL) loaded — reveals injected or malicious modules (T1059/T1620).', category: 'Execution', techniqueId: 'T1059.001' },
  8: { significance: 'Sysmon CreateRemoteThread — classic code-injection / migration indicator (T1055).', category: 'Defense Evasion', techniqueId: 'T1055' },
  9: { significance: 'Sysmon RawAccessRead — reading process memory directly (e.g., lsass dumping, T1003.001).', category: 'Credential Access', techniqueId: 'T1003.001' },
  10: { significance: 'Sysmon ProcessAccess — opens another process; common in lsass dumping and injection (T1003/T1055).', category: 'Credential Access', techniqueId: 'T1003.001' },
  11: { significance: 'Sysmon FileCreate — dropped files / staging artifacts (T1105).', category: 'Persistence', techniqueId: 'T1105' },
  12: { significance: 'Sysmon RegistryEvent (key/value create/delete) — persistence via Run keys (T1112/T1547).', category: 'Persistence', techniqueId: 'T1112' },
  13: { significance: 'Sysmon RegistryEvent (value set) — persistence/defense-evasion registry writes (T1112).', category: 'Persistence', techniqueId: 'T1112' },
  14: { significance: 'Sysmon RegistryEvent (key/value rename) — stealthy persistence modification.' },
  15: { significance: 'Sysmon FileCreateStreamHash — Alternate Data Stream creation (ads/Zone.Identifier, T1096).', category: 'Defense Evasion', techniqueId: 'T1096' },
  16: { significance: 'Sysmon configuration changed — attacker may have weakened logging.' },
  17: { significance: 'Sysmon PipeEvent created — named pipe for inter-process C2 (T1095).', category: 'Network', techniqueId: 'T1095' },
  18: { significance: 'Sysmon PipeEvent connected — named pipe connection (lateral movement / C2).', category: 'Network', techniqueId: 'T1095' },
  19: { significance: 'Sysmon WmiEvent (filter) — WMI persistence (T1546.003).', category: 'Persistence', techniqueId: 'T1546.003' },
  20: { significance: 'Sysmon WmiEvent (consumer) — WMI persistence (T1546.003).', category: 'Persistence', techniqueId: 'T1546.003' },
  21: { significance: 'Sysmon WmiEvent (binding) — WMI persistence binding (T1546.003).', category: 'Persistence', techniqueId: 'T1546.003' },
  22: { significance: 'Sysmon DNS query — reveals C2 domains and beaconing (T1071/T1483).', category: 'Network', techniqueId: 'T1071.001' },
  23: { significance: 'Sysmon FileDelete (archive) — anti-forensics / evidence removal (T1070).', category: 'Defense Evasion', techniqueId: 'T1070' },
  24: { significance: 'Sysmon ClipboardChange — clipboard capture (credential/data theft).', category: 'Collection', techniqueId: 'T1115' },
  25: { significance: 'Sysmon ProcessTampering — hollowing/injection of a process (T1055).', category: 'Defense Evasion', techniqueId: 'T1055' },
  26: { significance: 'Sysmon FileDelete logged — anti-forensics file removal (T1070).', category: 'Defense Evasion', techniqueId: 'T1070' },
  27: { significance: 'Sysmon FileBlockExecutable — execution blocked by Sysmon policy.', techniqueId: 'T1059' },
  28: { significance: 'Sysmon FileBlockShredding — secure-delete blocked by Sysmon policy.', techniqueId: 'T1070' },
  29: { significance: 'Sysmon FileBlockCertificate — certificate-based block by Sysmon policy.', techniqueId: 'T1059' },
  255: { significance: 'Sysmon error event — Sysmon itself reported a processing error.' },

  // --- Windows PowerShell / Script Block ---
  400: { significance: 'Engine state changed (PowerShell start/stop) — scopes a PowerShell session.' },
  403: { significance: 'PowerShell engine stopped — ends the session scoped by Event ID 400.' },
  4103: { significance: 'PowerShell module logging — executed cmdlets/pipeline details (T1059.001).', category: 'Execution' },
  4104: {
    significance: 'PowerShell script block logged — detects obfuscated/encoded commands and malicious scripts (T1059.001).',
    category: 'Execution',
  },

  // --- System / other common providers ---
  6005: { significance: 'Event Log service started — event log boot marker.' },
  6006: { significance: 'Event Log service stopped — event log shutdown marker.' },
  6009: { significance: 'Operating system startup information — boot marker.' },
  7000: { significance: 'Service failed to start — review the failing service name.' },
};

// Event IDs worth surfacing across Security, Sysmon, PowerShell and System logs.
const INTERESTING_IDS = new Set<number>([
  400, 403, 4103, 4104, 6005, 6006, 6009, 7000, 7045,
  4624, 4625, 4634, 4648, 4672, 4688, 4689, 4697, 4698, 4699, 4720, 4722, 4724, 4728, 4732, 4738,
  4740, 4768, 4769, 4771, 4776, 4781, 4798, 4799, 5140, 5145,
  1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
  27, 28, 29, 255,
]);

function classify(eventId: number): EventMeta {
  return (
    EVENT_META[eventId] ?? {
      significance: `Event ID ${eventId} — automatically extracted from the EVTX binary XML. Not in the built-in classification table; review EventData fields for forensic relevance.`,
    }
  );
}

// Auto-suggest MITRE ATT&CK technique based on EventID.
const MITRE_BY_EVENT_ID: Record<number, string> = {
  4624: 'T1078', 4625: 'T1110', 4648: 'T1078',
  4688: 'T1059.003', 4697: 'T1543.003',
  4698: 'T1053.005', 4720: 'T1136.001',
  4689: 'T1059.003',
  4724: 'T1110',
  7045: 'T1543.003',
  5140: 'T1021.001', 5145: 'T1021.001',
  1: 'T1059.003', 3: 'T1043', 7: 'T1059.001',
  8: 'T1055', 9: 'T1003.001', 10: 'T1003.001',
  11: 'T1105', 12: 'T1112', 13: 'T1112',
  15: 'T1096', 17: 'T1095', 18: 'T1095',
  19: 'T1546.003', 20: 'T1546.003', 21: 'T1546.003',
  22: 'T1071.001', 23: 'T1070', 24: 'T1115',
  25: 'T1055', 26: 'T1070',
  4103: 'T1059.001', 4104: 'T1059.001',
};

// ---------------------------------------------------------------------------
// UTF-16 little-endian decoding helpers
// ---------------------------------------------------------------------------
function decodeWString(bytes: Uint8Array, start: number, lengthBytes: number): string {
  const n = Math.floor(lengthBytes / 2);
  let s = '';
  for (let j = 0; j < n; j++) {
    const code = bytes[start + 2 * j] | (bytes[start + 2 * j + 1] << 8);
    if (code === 0) break;
    s += String.fromCharCode(code);
  }
  return s;
}

function formatGuid(bytes: Uint8Array, start: number): string {
  if (start + 16 > bytes.length) return 'unknown-guid';
  const hex = (off: number, len: number) =>
    Array.from(bytes.slice(off, off + len))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  return `${hex(start, 4)}-${hex(start + 4, 2)}-${hex(start + 6, 2)}-${hex(start + 8, 2)}-${hex(start + 10, 6)}`;
}

function formatSid(bytes: Uint8Array, start: number, size: number): string {
  if (size < 8 || start + 8 > bytes.length) return 'unknown-sid';
  const rev = bytes[start];
  const subCount = bytes[start + 1];
  const authority =
    (bytes[start + 2] << 40) |
    (bytes[start + 3] << 32) |
    (bytes[start + 4] << 24) |
    (bytes[start + 5] << 16) |
    (bytes[start + 6] << 8) |
    bytes[start + 7];
  const parts = [`S-${rev}-${authority}`];
  let off = start + 8;
  for (let i = 0; i < subCount && off + 4 <= start + size && off + 4 <= bytes.length; i++) {
    const sub = (bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0;
    parts.push(String(sub));
    off += 4;
  }
  return parts.join('-');
}

function formatSystemTime(bytes: Uint8Array, start: number): string {
  if (start + 16 > bytes.length) return 'unknown-systime';
  const w = (i: number) => bytes[start + i] | (bytes[start + i + 1] << 8);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${w(0)}-${pad(w(2))}-${pad(w(6))}T${pad(w(8))}:${pad(w(10))}:${pad(w(12))}.${String(w(14)).padStart(3, '0')}Z`;
}

function decToHex(n: number): string {
  return '0x' + (n >>> 0).toString(16).toUpperCase();
}
function bytesToInt8(bytes: Uint8Array, start: number): number {
  const v = bytes[start];
  return v >= 0x80 ? v - 0x100 : v;
}
function bytesToInt16(bytes: Uint8Array, start: number): number {
  const v = bytes[start] | (bytes[start + 1] << 8);
  return v >= 0x8000 ? v - 0x10000 : v;
}
function readUInt(bytes: Uint8Array, start: number, len: number): number {
  let v = 0;
  for (let i = 0; i < len; i++) v += bytes[start + i] * Math.pow(256, i);
  return v;
}
function readInt(bytes: Uint8Array, start: number, len: number): number {
  let v = 0;
  for (let i = 0; i < len; i++) v |= bytes[start + i] << (8 * i);
  if (len === 4 && v >= 0x80000000) v -= 0x100000000;
  if (len === 2 && v >= 0x8000) v -= 0x10000;
  if (len === 1 && v >= 0x80) v -= 0x100;
  return v;
}

// Render a substitution value (already read from the substitution array) to a
// human-readable forensic string based on its BinXml type.
function formatValue(type: number, data: Uint8Array, start: number, size: number): string {
  const baseType = type & 0x7f;
  const maxLen = Math.max(0, Math.min(size, data.byteLength - start < 0 ? 0 : data.byteLength - start));
  const dv = new DataView(data.buffer, data.byteOffset + start, maxLen);
  switch (baseType) {
    case 0x01: // NullTerminatedString
    case 0x02: // AnsiString
    case 0x0b: // BinaryXmlType
    case 0x21: // BinHex
    case 0x0c: {
      const raw = decodeWString(data, start, size);
      return raw.split('\u0000').filter(Boolean).join(', ');
    }
    case 0x03:
      return size < 1 ? '' : String(bytesToInt8(data, start));
    case 0x04:
      return size < 1 ? '' : String(data[start]);
    case 0x05:
      return size < 2 ? '' : String(bytesToInt16(data, start));
    case 0x06: // UInt16 (EventID lives here)
      return size < 2 ? '' : String(data[start] | (data[start + 1] << 8));
    case 0x07: // Int32
    case 0x0f: // Int64
    case 0x13:
    case 0x14:
    case 0x15:
      return String(readInt(data, start, Math.min(size, 8)));
    case 0x08: // UInt32
    case 0x10: // UInt64
    case 0x16:
    case 0x17:
      return String(readUInt(data, start, Math.min(size, 8)));
    case 0x09: // Float
    case 0x0a: // Double
    case 0x12:
      if (size >= 8) return String(dv.getFloat64(0, true));
      if (size >= 4) return String(dv.getFloat32(0, true));
      return '';
    case 0x0d: // Boolean
      return size >= 1 ? (data[start] !== 0 ? 'true' : 'false') : '';
    case 0x0e: // Binary
      return Array.from(data.slice(start, start + size))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join(' ');
    case 0x11: // Guid
      return formatGuid(data, start);
    case 0x18: // FileTime
      return filetimeToISOString(
        data[start] | (data[start + 1] << 8) | (data[start + 2] << 16) | (data[start + 3] << 24),
        data[start + 4] | (data[start + 5] << 8) | (data[start + 6] << 16) | (data[start + 7] << 24),
      );
    case 0x19: // SYSTEMTIME
      return formatSystemTime(data, start);
    case 0x1a: // SID
      return formatSid(data, start, size);
    case 0x1b: // HexInt32
    case 0x1c: // HexInt64
      return decToHex(readUInt(data, start, Math.min(size, 8)));
    default:
      return decodeWString(data, start, size).split('\u0000').filter(Boolean).join(', ');
  }
}

// ---------------------------------------------------------------------------
// Binary-XML node model + parser state
// ---------------------------------------------------------------------------
interface BXmlNode {
  name: string;
  attributes: Record<string, string>;
  text: string;
  children: BXmlNode[];
}
interface Substitution {
  type: number;
  offset: number;
  size: number;
}
interface TemplateDef {
  fragmentStart: number;
  fragmentLength: number;
  substitutions: Substitution[];
}
interface State {
  bytes: Uint8Array;
  view: DataView;
  pos: number;
  end: number;
  subs: Substitution[]; // current working substitution array
  names: Map<number, string>;
  templates: Map<number, TemplateDef>;
  depth: number;
  last: string[] | null;
}

function readName(state: State, nameOffset: number): string {
  const abs = nameOffset; // name strings are absolute within the file
  const cached = state.names.get(abs);
  if (cached !== undefined) return cached;
  let result = '';
  if (abs + 2 <= state.bytes.length) {
    const len = state.view.getUint16(abs, true) * 2;
    const start = abs + 2;
    if (start + len <= state.bytes.length) result = decodeWString(state.bytes, start, len);
  }
  state.names.set(abs, result);
  return result;
}

function getSubValue(state: State, idx: number): string {
  const sub = state.subs[idx];
  if (!sub) return '';
  if (sub.type === 0x20) return '[XML fragment]';
  return formatValue(sub.type, state.bytes, sub.offset, sub.size);
}

function readContent(state: State): BXmlNode[] {
  const out: BXmlNode[] = [];
  const { bytes, view } = state;
  while (state.pos < state.end) {
    if (state.depth > 80) break;
    const token = bytes[state.pos];
    if (token === 0x00) break; // EndOfStream
    if (token === 0x01) {
      // FragmentHeader: token(1) + (2 unknown) — skip
      state.pos += 3;
      continue;
    }
    if (token === 0x02 || token === 0x42) {
      // CloseStartElement
      state.pos += token === 0x02 ? 1 : 2;
      break;
    }
    if (token === 0x03 || token === 0x43) {
      state.pos += 3;
      continue;
    }
    if (token === 0x04 || token === 0x44) {
      const node = readElement(state);
      if (node) out.push(node);
      continue;
    }
    if (token === 0x05 || token === 0x45) {
      // TextValue / AttributeValue — inline wstring
      const size = view.getUint16(state.pos + 1, true);
      const start = state.pos + 3;
      if (state.last) state.last.push(decodeWString(bytes, start, size));
      state.pos = start + size;
      continue;
    }
    if (token === 0x06 || token === 0x46) {
      state.pos += 6;
      continue;
    }
    if (token === 0x07 || token === 0x47) {
      state.pos += 3;
      continue;
    }
    if (token === 0x0a || token === 0x4a) {
      // TemplateInstance — render its cached fragment with the working subs
      state.pos = readTemplateInstance(state);
      continue;
    }
    if (token === 0x08 || token === 0x48) {
      const idx = view.getUint16(state.pos + 1, true);
      if (state.last) state.last.push(getSubValue(state, idx));
      state.pos += 7;
      continue;
    }
    if (token === 0x09 || token === 0x49) {
      const idx = view.getUint16(state.pos + 1, true);
      if (state.subs[idx] && state.subs[idx].type !== 0x20 && state.last) {
        state.last.push(getSubValue(state, idx));
      }
      state.pos += 7;
      continue;
    }
    if (token === 0x0b || token === 0x4b || token === 0x0c || token === 0x4c) {
      state.pos += 3;
      continue;
    }
    // Unknown token — stop to avoid runaway misalignment
    break;
  }
  return out;
}

function readElement(state: State): BXmlNode | null {
  const { bytes, view } = state;
  const nameOffset = view.getUint16(state.pos + 1, true);
  const name = readName(state, nameOffset);
  const node: BXmlNode = { name, attributes: {}, text: '', children: [] };

  const attrListSize = view.getUint32(state.pos + 3, true);
  const attrStart = state.pos + 7;
  const attrEnd = Math.min(attrStart + attrListSize, state.end);

  let p = attrStart;
  while (p + 6 <= attrEnd) {
    const at = bytes[p];
    if (at !== 0x06 && at !== 0x46) break;
    const aNameOff = view.getUint16(p + 1, true);
    const aName = readName(state, aNameOff);
    let v = '';
    let q = p + 6;
    while (q < attrEnd) {
      const vt = bytes[q];
      if (vt === 0x06 || vt === 0x46) break;
      if (vt === 0x05 || vt === 0x45) {
        const sz = view.getUint16(q + 1, true);
        v += decodeWString(bytes, q + 3, sz);
        q += 3 + sz;
      } else if (vt === 0x08 || vt === 0x48 || vt === 0x09 || vt === 0x49) {
        const idx = view.getUint16(q + 1, true);
        if (state.subs[idx] && state.subs[idx].type !== 0x20) v += getSubValue(state, idx);
        q += 7;
      } else if (vt === 0x0c || vt === 0x4c) {
        q += 3;
      } else {
        break;
      }
    }
    if (aName) node.attributes[aName] = v;
    p = q;
  }

  // Element content
  const prevLast = state.last;
  state.last = [];
  state.depth++;
  state.pos = attrStart + attrListSize;
  readContent(state);
  state.depth--;

  node.text = state.last.join('').trim();
  state.last = prevLast;

  // Consume the trailing CloseStartElement if we are sitting on it.
  if (state.pos < state.end && (bytes[state.pos] === 0x02 || bytes[state.pos] === 0x42)) {
    state.pos += bytes[state.pos] === 0x02 ? 1 : 2;
  }
  return node;
}

function readTemplateInstance(state: State): number {
  const { bytes, view } = state;
  const nodeRel = state.pos;
  const templateOffsetRel = view.getUint32(state.pos + 6, true);
  const templateAbs = templateOffsetRel; // absolute within the file

  if (state.depth > 80) {
    state.pos = nodeRel + 10;
    return state.pos;
  }

  let tmpl = state.templates.get(templateAbs);
  if (!tmpl) {
    const defPos = templateAbs;
    const fragStart = defPos + 24;

    // Measure fragment by cloning state and parsing it with an empty substitution
    // array (we only need the byte span, not real values, during measurement).
    const saved = { pos: state.pos, end: state.end, subs: state.subs, last: state.last, depth: state.depth };
    const measure: State = { ...state, pos: fragStart, end: bytes.length, subs: [], last: null, depth: 0 };
    readContent(measure);
    const fragEnd = measure.pos;
    const fragLength = fragEnd - fragStart;

    // The substitution array lives in the RECORD BODY immediately after all
    // fragment+subst-token bytes (not in the template definition). Compute it
    // from the measured body span: bodySpan = (nodeRel - saved.pos) + fragLength,
    // and the body's substitution array starts at saved.pos + bodySpan.
    const bodySpan = (nodeRel - saved.pos) + fragLength;
    const subsStart = saved.pos + bodySpan;

    const subs: Substitution[] = [];
    if (subsStart + 4 <= bytes.length) {
      const subCount = view.getUint32(subsStart, true);
      let sp = subsStart + 4;
      for (let i = 0; i < subCount; i++) {
        if (sp + 4 > bytes.length) break;
        const subSize = view.getUint16(sp, true);
        const subType = bytes[sp + 2];
        subs.push({ type: subType, offset: sp + 4, size: subSize });
        sp += 4 + subSize;
      }
    }
    tmpl = { fragmentStart: fragStart, fragmentLength: fragLength, substitutions: subs };
    state.templates.set(templateAbs, tmpl);

    // restore original state
    state.pos = saved.pos;
    state.end = saved.end;
    state.subs = saved.subs;
    state.last = saved.last;
    state.depth = saved.depth;
  }

  // Render the template fragment using the record body's substitution array.
  const saved = { pos: state.pos, subs: state.subs, last: state.last };
  state.pos = tmpl.fragmentStart;
  state.subs = tmpl.substitutions;
  state.last = null;
  readContent(state);

  // Step past TemplateInstance node header (10 bytes) to continue parsing
  // the rest of the record body after the EventData element.
  state.pos = saved.pos + 10;
  state.subs = saved.subs;
  state.last = saved.last;
  return state.pos;
}

// ---------------------------------------------------------------------------
// Helpers to walk the rendered tree
// ---------------------------------------------------------------------------
function findChild(node: BXmlNode | null, name: string): BXmlNode | null {
  if (!node) return null;
  for (const c of node.children) if (c.name === name) return c;
  return null;
}

interface DataField {
  name: string;
  value: string;
}

function collectData(node: BXmlNode | null, acc: DataField[]): void {
  if (!node) return;
  if (node.name === 'Data') {
    const name = node.attributes['Name'] || `Data[${acc.length}]`;
    acc.push({ name, value: node.text });
  } else if (node.name === 'Param') {
    acc.push({ name: `Param[${acc.length}]`, value: node.text });
  }
  for (const c of node.children) collectData(c, acc);
}

function collectUserData(node: BXmlNode | null, acc: DataField[]): void {
  if (!node) return;
  const containers = new Set(['EventData', 'UserData', 'RenderingInfo', 'Provider', 'System', 'Event']);
  if (!containers.has(node.name) && node.text) {
    acc.push({ name: node.name, value: node.text });
  }
  for (const c of node.children) collectUserData(c, acc);
}

// Detect the EventID by scanning the name-typed System section of the record
// (little-endian UInt16). Scanning only the System portion avoids false hits
// from elsewhere in the record body.
function scanEventIdInSystem(bytes: Uint8Array, start: number, end: number): number | null {
  for (let k = start; k + 4 <= end; k++) {
    const v = bytes[k] | (bytes[k + 1] << 8) | (bytes[k + 2] << 16) | (bytes[k + 3] << 24);
    if (INTERESTING_IDS.has(v)) return v;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------
export async function parseEvtx(buffer: ArrayBuffer, sourceFile: string): Promise<Finding[]> {
  const bytes = new Uint8Array(buffer);
  const view = new DataView(buffer);

  for (let i = 0; i < FILE_SIGNATURE.length; i++) {
    if (bytes[i] !== FILE_SIGNATURE[i]) {
      throw new Error('Not a valid EVTX file — missing "ElfFile" header signature.');
    }
  }

  const findings: Finding[] = [];
  let seq = 0;
  let recordsParsed = 0;
  let truncated = false;
  let lastWrittenTime = new Date(0).toISOString();

  const numChunks = Math.floor((bytes.length - FILE_HEADER_SIZE) / CHUNK_SIZE);
  const names = new Map<number, string>();
  const templates = new Map<number, TemplateDef>();

  for (let c = 0; c < numChunks; c++) {
    const chunkBase = FILE_HEADER_SIZE + c * CHUNK_SIZE;
    let sigOk = true;
    for (let i = 0; i < CHUNK_SIGNATURE.length; i++) {
      if (bytes[chunkBase + i] !== CHUNK_SIGNATURE[i]) {
        sigOk = false;
        break;
      }
    }
    if (!sigOk) continue;

    let recOffset = chunkBase + CHUNK_HEADER_SIZE;
    const chunkEnd = chunkBase + CHUNK_SIZE;

    while (recOffset + 24 <= chunkEnd) {
      const signature = view.getUint32(recOffset, true);
      if (signature !== EVENT_RECORD_SIGNATURE) break;

      const size = view.getUint32(recOffset + 4, true);
      if (size <= 24 || recOffset + size > chunkEnd) break;

      const trailingSize = view.getUint32(recOffset + size - 4, true);
      if (trailingSize !== size) break;

      const recordEnd = recOffset + size;
      const writtenTimeLow = view.getUint32(recOffset + 16, true);
      const writtenTimeHigh = view.getUint32(recOffset + 20, true);
      const writtenTimeISO = filetimeToISOString(writtenTimeLow, writtenTimeHigh);
      lastWrittenTime = writtenTimeISO;

      const fragStart = recOffset + 24;

      const state: State = {
        bytes,
        view,
        pos: fragStart,
        end: recordEnd,
        subs: [],
        names,
        templates,
        depth: 0,
        last: null,
      };

      let eventId: number | null = null;
      let root: BXmlNode | null = null;
      try {
        const nodes = readContent(state);
        root = nodes.find((n) => n.name === 'Event') ?? nodes[0] ?? null;
        const system = findChild(root, 'System');

        if (system) {
          const idText = (findChild(system, 'EventID')?.text ?? '').trim();
          const parsed = parseInt(idText, 10);
          if (!Number.isNaN(parsed)) {
            eventId = parsed;
          }
        }
        if (eventId === null) {
          eventId = scanEventIdInSystem(bytes, fragStart, recordEnd);
        }

        if (eventId === null || !INTERESTING_IDS.has(eventId)) {
          recOffset += size;
          continue;
        }

        recordsParsed++;

        const meta = classify(eventId);
        // Auto-assigned MITRE technique: prefer EVENT_META's techniqueId, fall back to MITRE_BY_EVENT_ID.
        const autoTechnique = meta.techniqueId ?? MITRE_BY_EVENT_ID[eventId];
        const providerNode = findChild(system, 'Provider');
        const provider =
          providerNode?.attributes['Name'] || providerNode?.attributes['Guid'] || '(provider not extracted)';
        const computer = (findChild(system, 'Computer')?.text || '').trim() || 'not extracted';
        const channel = providerNode?.attributes['Channel'] || 'not extracted';

        const emit = (field: string, value: string, significance: string) => {
          const finalValue = value && value.trim() !== '' ? value : 'not extracted';
          findings.push({
            id: `evtx-${sourceFile}-${eventId}-${seq++}`,
            artifactType: 'EVTX',
            sourceFile,
            timestamp: writtenTimeISO,
            field,
            value: finalValue,
            forensicSignificance: significance,
            attackTechnique: field === 'EventID' ? autoTechnique : undefined,
          });
        };

        emit('EventID', String(eventId), meta.significance);
        emit('WrittenTime', writtenTimeISO, 'Time the event was written to the log; primary timeline anchor for correlation.');
        emit(
          'Provider',
          provider,
          'Source of the event (e.g., Microsoft-Windows-Security-Auditing, Microsoft-Windows-Sysmon/Operational). Identifies the subsystem that generated the record.',
        );
        emit('Computer', computer, 'Host that generated the event — anchors the activity to a specific endpoint.');
        emit('Channel', channel, 'Event log channel (e.g., Security, System, Microsoft-Windows-Sysmon/Operational).');

        const eventData = findChild(root, 'EventData');
        const userData = findChild(root, 'UserData');
        const dataFields: DataField[] = [];
        collectData(eventData, dataFields);
        if (dataFields.length === 0) collectUserData(userData, dataFields);

        const order = meta.order ?? [];
        const ordered = [
          ...order.map((n) => dataFields.find((d) => d.name === n)).filter(Boolean),
          ...dataFields.filter((d) => !order.includes(d.name)),
        ] as DataField[];

        for (const d of ordered) {
          emit(
            d.name,
            d.value,
            meta.category
              ? `[${meta.category}] ${d.name} — extracted from EventData for EventID ${eventId}.`
              : `${d.name} — extracted from EventData for EventID ${eventId}.`,
          );
          if (findings.length >= MAX_FINDINGS) {
            truncated = true;
            break;
          }
        }
        if (truncated) break;
      } catch {
        // A single malformed record must not abort the whole parse.
      }

      recOffset += size;
      if (recordsParsed >= MAX_RECORDS) {
        truncated = true;
        break;
      }
    }

    if (truncated) break;
    if (c % 2 === 1) {
      await new Promise((r) => setTimeout(r, 0));
    }
  }

  if (recordsParsed === 0) {
    throw new Error('No supported events (Security/Sysmon/PowerShell/System) found in this EVTX file.');
  }
  if (truncated) {
    findings.push({
      id: `evtx-${sourceFile}-notice-truncated`,
      artifactType: 'EVTX',
      sourceFile,
      timestamp: lastWrittenTime,
      field: 'Notice',
      value: 'Output truncated to protect the browser — increase MAX_FINDINGS in evtx.ts to raise the cap.',
      forensicSignificance: 'The source log was very large; not every event was emitted.',
    });
  }

  return findings;
}
