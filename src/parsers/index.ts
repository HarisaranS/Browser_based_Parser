import type { ArtifactType, EVTXData, ForensicFinding } from '../types';
import { parseLNK } from './lnk';
import { parseRegistry } from './registry';
import { parseEVTXWasm } from './evtx';
import { parsePrefetch } from './prefetch';
import { analyzeImage, generateImageFindings } from './stegano';
import { getWasmEvtxParser } from '../wasm-evtx';

export function detectFileType(fileName: string, buffer?: ArrayBuffer): ArtifactType {
  if (buffer && buffer.byteLength >= 4) {
    const view = new DataView(buffer);
    const sig = view.getUint32(0, true);
    if (sig === 0x0000004C) return 'lnk';
    if (sig === 0x66676572) return 'registry';
    if (buffer.byteLength >= 8) {
      const sig8 = new TextDecoder().decode(new Uint8Array(buffer, 0, 8));
      if (sig8.startsWith('ElfFile') || sig8.startsWith('ElfChnk')) return 'evtx';
    }
    if (sig === 0x044D414D || sig === 0x41434353) return 'prefetch';
    if (buffer.byteLength >= 4) {
      const pngSig = view.getUint32(0, false);
      if (pngSig === 0x89504E47) return 'image';
    }
    if (buffer.byteLength >= 3) {
      const b0 = view.getUint8(0), b1 = view.getUint8(1), b2 = view.getUint8(2);
      if (b0 === 0xFF && b1 === 0xD8 && b2 === 0xFF) return 'image';
      if (b0 === 0x42 && b1 === 0x4D) return 'image';
    }
  }
  const ext = fileName.toLowerCase();
  if (ext.endsWith('.lnk')) return 'lnk';
  if (ext.endsWith('.hiv') || ext.endsWith('.reg')) return 'registry';
  if (ext.endsWith('.evtx')) return 'evtx';
  if (ext.endsWith('.pf')) return 'prefetch';
  if (ext.endsWith('.png') || ext.endsWith('.jpg') || ext.endsWith('.jpeg') || ext.endsWith('.bmp')) return 'image';
  return 'unknown';
}

function readUint32LE(view: DataView, offset: number): number {
  if (offset + 4 > view.byteLength) throw new RangeError('Out of bounds');
  return view.getUint32(offset, true);
}

function autoDetectFileType(buffer: ArrayBuffer): ArtifactType {
  if (buffer.byteLength < 4) return 'unknown';
  const view = new DataView(buffer);

  const sig = readUint32LE(view, 0);
  if (sig === 0x0000004C) return 'lnk';
  if (sig === 0x66676572) return 'registry';
  if (sig === 0x6E696268) return 'registry';
  if (sig === 0x044D414D) return 'prefetch';

  if (buffer.byteLength >= 8) {
    const sig8 = new TextDecoder().decode(new Uint8Array(buffer, 0, 8));
    if (sig8.startsWith('ElfFile')) return 'evtx';
    if (sig8.startsWith('ElfChnk')) return 'evtx';
  }

  if (buffer.byteLength >= 4) {
    const sig4 = new TextDecoder().decode(new Uint8Array(buffer, 0, 4));
    if (sig4 === 'SCCA') return 'prefetch';
  }

  return 'unknown';
}

export { parseLNK, parseRegistry, parsePrefetch };

function safeRandomId(): string {
  try {
    return crypto.randomUUID();
  } catch {
    return 'xxxx-xxxx-xxxx-xxxx'.replace(/x/g, () => Math.floor(Math.random() * 16).toString(16));
  }
}

function finding(p: Omit<ForensicFinding, 'notes' | 'mitreTags' | 'highlightedEntity'>): ForensicFinding {
  return { ...p, notes: [], mitreTags: [], highlightedEntity: null };
}

export async function parseArtifact(buffer: ArrayBuffer, fileType: ArtifactType, fileName: string): Promise<ForensicFinding[]> {
  const detectedType = fileType === 'unknown' ? autoDetectFileType(buffer) : fileType;

  switch (detectedType) {
    case 'lnk':
      return generateLNKFindings(parseLNK(buffer), fileName);
    case 'registry':
      return generateRegistryFindings(parseRegistry(buffer), fileName);
    case 'evtx': {
      const parseFn = await getWasmEvtxParser();
      const jsonStr = parseFn(new Uint8Array(buffer));
      const evtxData = parseEVTXWasm(jsonStr);
      return generateEVTXFindings(evtxData, fileName);
    }
    case 'prefetch':
      return generatePrefetchFindings(parsePrefetch(buffer), fileName);
    case 'image': {
      try {
        const analysis = await analyzeImage(buffer, fileName);
        return generateImageFindings(analysis, fileName).map(f => finding({
          id: safeRandomId(),
          timestamp: new Date().toISOString(),
          artifactType: 'image' as const,
          sourceFile: fileName,
          extractedField: f.extractedField,
          value: f.value,
          forensicSignificance: f.forensicSignificance,
          severity: f.severity,
          raw: f.raw,
        }));
      } catch {
        return [finding({
          id: safeRandomId(),
          timestamp: new Date().toISOString(),
          artifactType: 'image' as const,
          sourceFile: fileName,
          extractedField: 'Image File Detected',
          value: `${(buffer.byteLength / 1024).toFixed(1)} KB`,
          forensicSignificance: 'Image file detected but steganography analysis failed. Use the Steganography Quick-Check view for manual analysis.',
          severity: 'info' as const,
        })];
      }
    }
    default:
      throw new Error('Unable to detect or parse artifact type');
  }
}

function generateLNKFindings(data: ReturnType<typeof parseLNK>, source: string): ForensicFinding[] {
  const findings: ForensicFinding[] = [];
  const ts = data.creationTime !== 'N/A' ? data.creationTime : new Date().toISOString();
  const sig = (s: string) => s || 'N/A';

  findings.push(finding({
    id: safeRandomId(),
    timestamp: ts,
    artifactType: 'lnk',
    sourceFile: source,
    extractedField: 'Target Path',
    value: data.targetPath,
    forensicSignificance: 'Identifies the file or resource the shortcut points to — useful for establishing program execution or lateral movement.',
    severity: 'high',
  }));

  if (data.workingDirectory) {
    findings.push(finding({
      id: safeRandomId(),
      timestamp: ts,
      artifactType: 'lnk',
      sourceFile: source,
      extractedField: 'Working Directory',
      value: data.workingDirectory,
      forensicSignificance: 'Indicates execution context and working path — may reveal staging directories.',
      severity: 'medium',
    }));
  }

  if (data.commandLineArguments) {
    findings.push(finding({
      id: safeRandomId(),
      timestamp: ts,
      artifactType: 'lnk',
      sourceFile: source,
      extractedField: 'Command Line Arguments',
      value: data.commandLineArguments,
      forensicSignificance: 'Command-line arguments reveal execution intent — may contain encoded payloads or C2 infrastructure.',
      severity: 'critical',
    }));
  }

  findings.push(finding({
    id: safeRandomId(),
    timestamp: ts,
    artifactType: 'lnk',
    sourceFile: source,
    extractedField: 'Creation Time',
    value: data.creationTime,
    forensicSignificance: 'Creation timestamp helps establish timeline of when the shortcut was placed on the system.',
    severity: 'medium',
  }));

  findings.push(finding({
    id: safeRandomId(),
    timestamp: data.modificationTime !== 'N/A' ? data.modificationTime : ts,
    artifactType: 'lnk',
    sourceFile: source,
    extractedField: 'Modification Time',
    value: data.modificationTime,
    forensicSignificance: 'Modification timestamp may indicate tampering or updates to the shortcut.',
    severity: 'low',
  }));

  findings.push(finding({
    id: safeRandomId(),
    timestamp: data.accessTime !== 'N/A' ? data.accessTime : ts,
    artifactType: 'lnk',
    sourceFile: source,
    extractedField: 'Access Time',
    value: data.accessTime,
    forensicSignificance: 'Last access time indicates when the target was last accessed through this shortcut.',
    severity: 'low',
  }));

  if (data.volumeSerialNumber && data.volumeSerialNumber !== 'N/A') {
    findings.push(finding({
      id: safeRandomId(),
      timestamp: ts,
      artifactType: 'lnk',
      sourceFile: source,
      extractedField: 'Volume Serial Number',
      value: data.volumeSerialNumber,
      forensicSignificance: 'Volume serial number uniquely identifies the storage volume — useful for attribution.',
      severity: 'medium',
    }));
  }

  if (data.volumeType && data.volumeType !== 'N/A') {
    findings.push(finding({
      id: safeRandomId(),
      timestamp: ts,
      artifactType: 'lnk',
      sourceFile: source,
      extractedField: 'Volume Type',
      value: data.volumeType,
      forensicSignificance: 'Volume type (Fixed, Removable, Remote) indicates storage medium used.',
      severity: 'info',
    }));
  }

  findings.push(finding({
    id: safeRandomId(),
    timestamp: ts,
    artifactType: 'lnk',
    sourceFile: source,
    extractedField: 'File Size',
    value: data.fileSize.toString(),
    forensicSignificance: 'Target file size aids in identifying the specific executable referenced.',
    severity: 'info',
  }));

  if (data.macAddress && data.macAddress !== 'N/A') {
    findings.push(finding({
      id: safeRandomId(),
      timestamp: ts,
      artifactType: 'lnk',
      sourceFile: source,
      extractedField: 'MAC Address',
      value: data.macAddress,
      forensicSignificance: 'MAC address identifies the network interface card — useful for hardware attribution.',
      severity: 'high',
    }));
  }

  return findings;
}

function generateRegistryFindings(data: ReturnType<typeof parseRegistry>, source: string): ForensicFinding[] {
  const findings: ForensicFinding[] = [];

  findings.push(finding({
    id: safeRandomId(),
    timestamp: new Date().toISOString(),
    artifactType: 'registry',
    sourceFile: source,
    extractedField: 'Hive Name',
    value: data.hiveName,
    forensicSignificance: `Registry hive "${data.hiveName}" contains system configuration data critical for understanding system state.`,
    severity: 'info',
  }));

  const significantKeys = [
    'Run', 'RunOnce', 'RunServices', 'RunServicesOnce', 'Winlogon',
    'Userinit', 'Shell', 'PersistentModules', 'Policies', 'CurrentVersion',
    'CurrentControlSet', 'ControlSet', 'SAM', 'SECURITY', 'SOFTWARE', 'SYSTEM',
    'MountedDevices', 'VolumeInfo', 'UserAssist', 'MUICache', 'AppCompatCache',
    'AmCache', 'ShimCache', 'SRUM', 'BAM', 'DAM',
  ];

  for (const key of data.keys.slice(0, 2000)) {
    const isSignificant = significantKeys.some((sk) => key.path.toLowerCase().includes(sk.toLowerCase()));
    const severity = isSignificant ? 'high' as const : 'medium' as const;

    findings.push(finding({
      id: safeRandomId(),
      timestamp: key.lastWriteTimestamp,
      artifactType: 'registry',
      sourceFile: source,
      extractedField: 'Registry Key Path',
      value: key.path,
      forensicSignificance: isSignificant
        ? `Key "${key.path}" is a known persistence or configuration location. Last write: ${key.lastWriteTimestamp}.`
        : `Registry key at ${key.path} with ${key.subKeyCount} subkeys. Last modified: ${key.lastWriteTimestamp}.`,
      severity,
    }));

    for (const val of key.values.slice(0, 50)) {
      if (val.name === '(Default)' && val.data === '') continue;
      const isSuspicious = key.path.toLowerCase().includes('run') && val.data.toLowerCase().includes('.exe');
      findings.push(finding({
        id: safeRandomId(),
        timestamp: key.lastWriteTimestamp,
        artifactType: 'registry',
        sourceFile: source,
        extractedField: `Value: ${val.name}`,
        value: `${val.data} [Type: ${val.type}, Size: ${val.size}B]`,
        forensicSignificance: isSuspicious
          ? `PERSISTENCE: Value "${val.name}" in auto-run key contains executable reference. Investigate immediately.`
          : `Registry value "${val.name}" of type ${val.type}. Data size: ${val.size} bytes.`,
        severity: isSuspicious ? 'critical' : 'medium',
        raw: JSON.stringify({ key: key.path, valueName: val.name, valueType: val.type, data: val.data }),
      }));
    }
  }

  return findings;
}

function generateEVTXFindings(data: EVTXData, source: string): ForensicFinding[] {
  const findings: ForensicFinding[] = [];

  const importantEvents: Record<number, { significance: string; severity: 'critical' | 'high' | 'medium' | 'low' | 'info' }> = {
    1: { significance: 'SYSMON PROCESS CREATE: New process spawned. Check command-line arguments and parent process for malicious execution.', severity: 'high' },
    2: { significance: 'SYSMON FILE CREATION TIME CHANGE: File creation timestamp altered — possible timestomping anti-forensics.', severity: 'critical' },
    3: { significance: 'SYSMON NETWORK CONNECTION: Outbound connection detected. Check destination IP/port for C2 communication.', severity: 'high' },
    4: { significance: 'SYSMON SERVICE STATE CHANGE: Service state changed — monitor for persistence manipulation.', severity: 'medium' },
    5: { significance: 'SYSMON PROCESS TERMINATED: Process terminated. Correlate with creation events for lifecycle analysis.', severity: 'info' },
    6: { significance: 'SYSMON DRIVER LOADED: Kernel driver loaded — check for vulnerable or malicious driver loading.', severity: 'high' },
    7: { significance: 'SYSMON IMAGE LOADED: DLL/module loaded. Check for DLL sideloading or injection.', severity: 'medium' },
    8: { significance: 'SYSMON CREATE REMOTE THREAD: Remote thread injection detected — strong indicator of code injection.', severity: 'critical' },
    9: { significance: 'SYSMON PROCESS ACCESS: Process accessed another process — possible credential dumping or injection.', severity: 'critical' },
    10: { significance: 'SYSMON PROCESS ACCESS: Process accessed another process — possible credential dumping (ProcessAccess).', severity: 'critical' },
    11: { significance: 'SYSMON FILE CREATE: File created on disk. Check for malware droppers or suspicious file creation.', severity: 'high' },
    12: { significance: 'SYSMON REGISTRY EVENT: Registry key/value created or deleted. Check for persistence or configuration changes.', severity: 'high' },
    13: { significance: 'SYSMON REGISTRY VALUE SET: Registry value modified — check for persistence, defense evasion, or privilege escalation.', severity: 'high' },
    14: { significance: 'SYSMON REGISTRY KEY RENAME: Registry key renamed — possible defense evasion technique.', severity: 'medium' },
    15: { significance: 'SYSMON FILE CREATE STREAM HASH: Alternate data stream created — check for hidden data or malicious payloads.', severity: 'high' },
    16: { significance: 'SYSMON CONFIG CHANGE: Sysmon configuration changed — possible tampering to evade detection.', severity: 'critical' },
    17: { significance: 'SYSMON PIPE EVENT: Named pipe created or connected — check for lateral movement or C2.', severity: 'high' },
    18: { significance: 'SYSMON WMI EVENT: WMI event filter/activity detected — common persistence and execution mechanism.', severity: 'high' },
    19: { significance: 'SYSMON DNS QUERY: DNS query performed. Check for DGA domains or suspicious resolution.', severity: 'high' },
    22: { significance: 'SYSMON DNS QUERY (v2): DNS query performed. Inspect queried domain for C2 or exfiltration indicators.', severity: 'high' },
    23: { significance: 'SYSMON FILE DELETE: File deleted — check for anti-forensics or evidence destruction.', severity: 'high' },
    25: { significance: 'SYSMON PROCESS TAMPERING: Process image modified in memory — strong indicator of process hollowing or injection.', severity: 'critical' },
    26: { significance: 'SYSMON FILE DELETE DETECTED: File deletion detected. Check for evidence destruction.', severity: 'medium' },
    27: { significance: 'SYSMON FILE BLOCK EXECUTABLE: File execution blocked by policy.', severity: 'info' },
    28: { significance: 'SYSMON FILE BLOCK SHRED: File shred operation blocked.', severity: 'info' },
    29: { significance: 'SYSMON FILE BLOCK EXE: Executable file creation blocked.', severity: 'info' },
    4624: { significance: 'SUCCESSFUL LOGON: Indicates successful authentication. Track source IP and logon type for lateral movement.', severity: 'high' },
    4625: { significance: 'FAILED LOGON: Brute force or credential stuffing may be occurring. Check for multiple failures from same source.', severity: 'critical' },
    4634: { significance: 'LOGOFF: Account logoff recorded. Correlate with logon events for session duration.', severity: 'info' },
    4648: { significance: 'LOGON WITH EXPLICIT CREDS: RunAs or alternate credentials used — check for lateral movement.', severity: 'high' },
    4662: { significance: 'OBJECT ACCESS: An operation was performed on an object — check for sensitive data access.', severity: 'medium' },
    4672: { significance: 'SPECIAL PRIVILEGES ASSIGNED: Admin privileges assigned to logon session.', severity: 'high' },
    4688: { significance: 'PROCESS CREATION: New process spawned. Check command-line for malicious execution.', severity: 'high' },
    4697: { significance: 'SERVICE INSTALLED: Service installed — check for persistence mechanism.', severity: 'critical' },
    4698: { significance: 'SCHEDULED TASK CREATED: Persistence mechanism detected. Examine task actions and triggers.', severity: 'critical' },
    4699: { significance: 'SCHEDULED TASK DELETED: Scheduled task deleted — possible anti-forensics.', severity: 'medium' },
    4700: { significance: 'SCHEDULED TASK ENABLED: Scheduled task enabled — verify legitimacy.', severity: 'medium' },
    4701: { significance: 'SCHEDULED TASK DISABLED: Scheduled task disabled — possible defense evasion.', severity: 'medium' },
    4702: { significance: 'SCHEDULED TASK UPDATED: Scheduled task updated — check for persistence changes.', severity: 'medium' },
    4720: { significance: 'USER ACCOUNT CREATED: New account created — check for unauthorized access or persistence.', severity: 'critical' },
    4722: { significance: 'USER ACCOUNT ENABLED: User account enabled.', severity: 'info' },
    4724: { significance: 'ACCOUNT PASSWORD RESET ATTEMPT: Password reset attempted — possible credential compromise.', severity: 'high' },
    4728: { significance: 'SECURITY-ENABLED GLOBAL GROUP MEMBER ADDED: User added to privileged group.', severity: 'high' },
    4732: { significance: 'SECURITY-ENABLED LOCAL GROUP MEMBER ADDED: User added to local group.', severity: 'medium' },
    4735: { significance: 'LOCAL GROUP CHANGED: Security group changed — check for privilege escalation.', severity: 'medium' },
    4738: { significance: 'USER ACCOUNT CHANGED: User account attributes modified.', severity: 'medium' },
    4756: { significance: 'SECURITY-ENABLED UNIVERSAL GROUP MEMBER ADDED: User added to universal group.', severity: 'medium' },
    4765: { significance: 'SID HISTORY ENABLED: SID history attribute enabled — possible Golden Ticket attack.', severity: 'critical' },
    4776: { significance: 'NTLM AUTHENTICATION: Domain controller validated NTLM credentials.', severity: 'medium' },
    4778: { significance: 'TERMSERVICES SESSION RECONNECT: RDP session reconnected — check for lateral movement.', severity: 'high' },
    5140: { significance: 'NETWORK SHARE ACCESS: Shared folder accessed — check for lateral movement or data exfiltration.', severity: 'high' },
    5145: { significance: 'NETWORK SHARE OBJECT ACCESS: Network share object checked or accessed.', severity: 'medium' },
    7045: { significance: 'SERVICE INSTALLED: New Windows service created — common persistence mechanism.', severity: 'critical' },
  };

  for (const record of data.records.slice(0, 5000)) {
    const eventInfo = importantEvents[record.eventId];
    const eventDataStr = Object.entries(record.eventData)
      .map(([k, v]) => `${k}: ${v}`)
      .join(' | ');

    const image = record.eventData['Image'] || record.eventData['NewProcessName'] || record.eventData['TargetUserName'] || '';
    const commandLine = record.eventData['CommandLine'] || record.eventData['NewProcessName'] || '';
    const targetFilename = record.eventData['TargetFilename'] || record.eventData['ObjectName'] || '';
    const srcIp = record.eventData['IpAddress'] || record.eventData['SourceAddress'] || '';
    const destIp = record.eventData['DestinationIp'] || record.eventData['TargetAddress'] || '';
    const hashes = record.eventData['Hashes'] || '';
    const user = record.eventData['User'] || record.eventData['SubjectUserName'] || '';

    let significance = eventInfo?.significance || `Windows Event Log entry from ${record.providerName}. Event ID: ${record.eventId}.`;
    let severity: 'critical' | 'high' | 'medium' | 'low' | 'info' = eventInfo?.severity || 'info';

    if (!eventInfo) {
      if (record.eventId >= 1 && record.eventId <= 30) {
        significance = `Sysmon Event ID ${record.eventId} from ${record.providerName}. Channel: ${record.channel}.`;
        severity = 'medium';
      } else if (record.eventId >= 4600 && record.eventId < 4700) {
        significance = `Security Event ID ${record.eventId} from ${record.providerName}. Channel: ${record.channel}.`;
        severity = 'medium';
      } else if (record.eventId >= 7000 && record.eventId < 7100) {
        significance = `System Service Event ID ${record.eventId} from ${record.providerName}.`;
        severity = 'medium';
      }
    }

    const valueParts = [
      `Provider: ${record.providerName}`,
      `Channel: ${record.channel}`,
      `Computer: ${record.computer}`,
      `RecordID: ${record.eventRecordId}`,
    ];
    if (image) valueParts.push(`Image: ${image}`);
    if (commandLine) valueParts.push(`CmdLine: ${commandLine}`);
    if (targetFilename) valueParts.push(`Target: ${targetFilename}`);
    if (srcIp) valueParts.push(`SrcIP: ${srcIp}`);
    if (destIp) valueParts.push(`DestIP: ${destIp}`);
    if (user) valueParts.push(`User: ${user}`);
    if (hashes) valueParts.push(`Hashes: ${hashes}`);

    findings.push(finding({
      id: safeRandomId(),
      timestamp: record.timestamp,
      artifactType: 'evtx',
      sourceFile: source,
      extractedField: `Event ID ${record.eventId}`,
      value: valueParts.join(' | '),
      forensicSignificance: significance,
      severity,
      raw: eventDataStr.substring(0, 512),
    }));
  }

  return findings;
}

function generatePrefetchFindings(data: ReturnType<typeof parsePrefetch>, source: string): ForensicFinding[] {
  const findings: ForensicFinding[] = [];

  findings.push(finding({
    id: safeRandomId(),
    timestamp: data.lastRunTime !== 'N/A' ? data.lastRunTime : new Date().toISOString(),
    artifactType: 'prefetch',
    sourceFile: source,
    extractedField: 'Executable Name',
    value: data.executableName,
    forensicSignificance: `Prefetch file for "${data.executableName}" proves program execution on this system.`,
    severity: 'high',
  }));

  findings.push(finding({
    id: safeRandomId(),
    timestamp: data.lastRunTime !== 'N/A' ? data.lastRunTime : new Date().toISOString(),
    artifactType: 'prefetch',
    sourceFile: source,
    extractedField: 'Run Count',
    value: data.runCount.toString(),
    forensicSignificance: `Program has been executed ${data.runCount} times — helps establish usage patterns.`,
    severity: 'medium',
  }));

  findings.push(finding({
    id: safeRandomId(),
    timestamp: data.lastRunTime,
    artifactType: 'prefetch',
    sourceFile: source,
    extractedField: 'Last Run Time',
    value: data.lastRunTime,
    forensicSignificance: 'Last execution timestamp — critical for timeline reconstruction.',
    severity: 'high',
  }));

  findings.push(finding({
    id: safeRandomId(),
    timestamp: data.creationTime,
    artifactType: 'prefetch',
    sourceFile: source,
    extractedField: 'Creation Time',
    value: data.creationTime,
    forensicSignificance: 'When the prefetch file was created — earliest known execution.',
    severity: 'medium',
  }));

  if (data.volumeInformation.length > 0) {
    for (const vol of data.volumeInformation) {
      findings.push(finding({
        id: safeRandomId(),
        timestamp: data.lastRunTime !== 'N/A' ? data.lastRunTime : new Date().toISOString(),
        artifactType: 'prefetch',
        sourceFile: source,
        extractedField: 'Volume Serial',
        value: vol.serialNumber,
        forensicSignificance: `Volume serial ${vol.serialNumber} identifies the storage device. Path: ${vol.path}`,
        severity: 'medium',
      }));
    }
  }

  findings.push(finding({
    id: safeRandomId(),
    timestamp: data.lastRunTime !== 'N/A' ? data.lastRunTime : new Date().toISOString(),
    artifactType: 'prefetch',
    sourceFile: source,
    extractedField: 'Referenced Files Count',
    value: data.referencedFiles.length.toString(),
    forensicSignificance: `${data.referencedFiles.length} files referenced — indicates complexity of application and loaded dependencies.`,
    severity: 'info',
  }));

  const suspiciousExts = ['.dll', '.exe', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.hta'];
  for (const file of data.referencedFiles.slice(0, 200)) {
    const ext = file.toLowerCase().split('.').pop();
    if (ext && suspiciousExts.some((se) => file.toLowerCase().endsWith(se)) && !file.toLowerCase().includes(data.executableName.toLowerCase())) {
      findings.push(finding({
        id: safeRandomId(),
        timestamp: data.lastRunTime !== 'N/A' ? data.lastRunTime : new Date().toISOString(),
        artifactType: 'prefetch',
        sourceFile: source,
        extractedField: 'Referenced File',
        value: file,
        forensicSignificance: `Referenced executable/DLL loaded by ${data.executableName} — investigate for supply chain compromise.`,
        severity: 'medium',
      }));
    }
  }

  return findings;
}
