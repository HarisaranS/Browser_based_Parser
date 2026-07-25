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

  if (data.accessTime && data.accessTime !== 'N/A') {
    findings.push(finding({
      id: safeRandomId(),
      timestamp: data.accessTime,
      artifactType: 'lnk',
      sourceFile: source,
      extractedField: 'Access Time',
      value: data.accessTime,
      forensicSignificance: 'Last access time indicates when the target was last accessed through this shortcut.',
      severity: 'low',
    }));
  }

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

  if (data.volumeLabel && data.volumeLabel !== 'N/A') {
    findings.push(finding({
      id: safeRandomId(),
      timestamp: ts,
      artifactType: 'lnk',
      sourceFile: source,
      extractedField: 'Volume Label',
      value: data.volumeLabel,
      forensicSignificance: 'Volume label provides a human-readable identifier for the storage volume — useful for USB drive attribution.',
      severity: 'medium',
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
  const MAX_FINDINGS = 500;
  const MAX_VALUE_FINDINGS = 200;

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

  let valueFindings = 0;

  for (const key of data.keys.slice(0, 2000)) {
    if (findings.length >= MAX_FINDINGS) break;

    const isSignificant = significantKeys.some((sk) => key.path.toLowerCase().includes(sk.toLowerCase()));
    if (!isSignificant && key.values.length === 0 && findings.length > 50) continue;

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
      if (findings.length >= MAX_FINDINGS || valueFindings >= MAX_VALUE_FINDINGS) break;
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
      valueFindings++;
    }
  }

  return findings;
}

function evtxFinding(
  record: EVTXRecord, source: string, field: string, value: string, sig: string, sev: 'critical' | 'high' | 'medium' | 'low' | 'info',
): ForensicFinding {
  return finding({
    id: safeRandomId(), timestamp: record.timestamp, artifactType: 'evtx', sourceFile: source,
    extractedField: `[${record.eventId}] ${field}`, value, forensicSignificance: sig, severity: sev,
    raw: `Provider: ${record.providerName} | Channel: ${record.channel} | Computer: ${record.computer} | RecordID: ${record.eventRecordId}`,
  });
}

function safeStr(d: Record<string, string>, ...keys: string[]): string {
  for (const k of keys) { const v = d[k]; if (v && v !== '-') return v; }
  return '';
}

const LOGON_TYPES: Record<string, string> = {
  '2': 'Interactive (logon at keyboard/screen)',
  '3': 'Network (\\\\share or iis)',
  '4': 'Batch (scheduled task)',
  '5': 'Service (service startup)',
  '7': 'Unlock (workstation unlocked)',
  '8': 'NetworkCleartext (credential sent in cleartext)',
  '9': 'NewCredentials (RunAs)',
  '10': 'RemoteInteractive (RDP/Terminal Services)',
  '11': 'CachedInteractive (cached domain credentials)',
};

function generateEVTXFindings(data: EVTXData, source: string): ForensicFinding[] {
  const findings: ForensicFinding[] = [];

  for (const record of data.records.slice(0, 5000)) {
    const { eventId, eventData, timestamp, providerName, channel, computer } = record;

    // 4624/4625 — Logon events
    if (eventId === 4624 || eventId === 4625) {
      const subjectUser = safeStr(eventData, 'SubjectUserName', 'SubjectUserSid');
      const targetUser = safeStr(eventData, 'TargetUserName', 'TargetUserSid');
      const srcIp = safeStr(eventData, 'IpAddress', 'SourceAddress');
      const logonType = eventData['LogonType'] || '';
      const authPkg = safeStr(eventData, 'AuthenticationPackageName', 'LogonProcessName');
      const isSuccess = eventId === 4624;
      const prefix = isSuccess ? 'SUCCESSFUL LOGON' : 'FAILED LOGON';

      if (targetUser) findings.push(evtxFinding(record, source, 'Target User', targetUser,
        `${prefix}: Account "${targetUser}" ${isSuccess ? 'authenticated successfully' : 'failed to authenticate'}.`, isSuccess ? 'high' : 'critical'));
      if (subjectUser && subjectUser !== targetUser) findings.push(evtxFinding(record, source, 'Subject User', subjectUser,
        `${prefix}: Initiating user "${subjectUser}" performed the logon operation.`, 'medium'));
      if (srcIp && srcIp !== '-' && srcIp !== '::1') findings.push(evtxFinding(record, source, 'Source IP Address', srcIp,
        `${prefix}: Remote logon originated from ${srcIp} — track for lateral movement.`, isSuccess ? 'high' : 'critical'));
      if (logonType) findings.push(evtxFinding(record, source, 'Logon Type', `${logonType} (${LOGON_TYPES[logonType] || 'Unknown'})`,
        `${prefix}: Logon type ${logonType} indicates the authentication method used.`, 'medium'));
      if (authPkg) findings.push(evtxFinding(record, source, 'Authentication Package', authPkg,
        `${prefix}: Authentication package "${authPkg}" validated the credentials.`, 'info'));

      if (!subjectUser && !targetUser && !srcIp && !logonType && !authPkg) {
        findings.push(evtxFinding(record, source, `Event ID ${eventId}`,
          `Provider: ${providerName} | Channel: ${channel} | Computer: ${computer}`,
          isSuccess ? 'Successful authentication recorded.' : 'Failed authentication recorded.', isSuccess ? 'medium' : 'high'));
      }
      continue;
    }

    // 4688 — Process creation
    if (eventId === 4688) {
      const newProc = safeStr(eventData, 'NewProcessName', 'ProcessName');
      const parentProc = safeStr(eventData, 'ParentProcessName');
      const cmdLine = safeStr(eventData, 'CommandLine');
      const pid = safeStr(eventData, 'NewProcessId', 'ProcessId');
      const parentPid = safeStr(eventData, 'ParentProcessId');
      const subjectUser = safeStr(eventData, 'SubjectUserName');

      if (newProc) findings.push(evtxFinding(record, source, 'New Process Name', newProc,
        `PROCESS CREATION: "${newProc}" was executed. Investigate for anomalous execution.`, 'high'));
      if (parentProc) findings.push(evtxFinding(record, source, 'Parent Process Name', parentProc,
        `PROCESS CREATION: Parent process "${parentProc}" spawned the new process — check for parent-child anomalies.`, 'high'));
      if (cmdLine) findings.push(evtxFinding(record, source, 'Command Line', cmdLine,
        `PROCESS CREATION: Command-line arguments reveal execution intent. ${cmdLine.toLowerCase().includes('powershell') || cmdLine.toLowerCase().includes('-enc') ? 'Encoded PowerShell detected — possible obfuscated execution.' : ''}`, cmdLine.toLowerCase().includes('powershell') ? 'critical' : 'high'));
      if (pid) findings.push(evtxFinding(record, source, 'Process ID (PID)', pid,
        'PROCESS CREATION: PID identifies the specific process instance.', 'info'));
      if (parentPid) findings.push(evtxFinding(record, source, 'Parent Process ID (Parent PID)', parentPid,
        'PROCESS CREATION: Parent PID links to the spawning process for chain analysis.', 'info'));
      if (subjectUser) findings.push(evtxFinding(record, source, 'Creator User', subjectUser,
        'PROCESS CREATION: User account that created the process.', 'medium'));
      continue;
    }

    // 4698 — Scheduled task
    if (eventId === 4698) {
      const taskName = safeStr(eventData, 'TaskName');
      const taskContent = safeStr(eventData, 'TaskContent');
      const subjectUser = safeStr(eventData, 'SubjectUserName');

      if (taskName) findings.push(evtxFinding(record, source, 'Task Name', taskName,
        `SCHEDULED TASK: "${taskName}" was created — common persistence mechanism. Examine task actions and triggers.`, 'critical'));
      if (subjectUser) findings.push(evtxFinding(record, source, 'Task Creator', subjectUser,
        `SCHEDULED TASK: User "${subjectUser}" created the task.`, 'medium'));
      if (taskContent) {
        const cmdMatch = taskContent.match(/<Command[^>]*>([^<]+)<\/Command>/i);
        if (cmdMatch) findings.push(evtxFinding(record, source, 'Task Command', cmdMatch[1],
          'SCHEDULED TASK: The command executed by the task.', 'critical'));
      }
      continue;
    }

    // 7045 — Service installation
    if (eventId === 7045) {
      const svcName = safeStr(eventData, 'ServiceName');
      const imagePath = safeStr(eventData, 'ImagePath', 'ServiceFileName');
      const accountName = safeStr(eventData, 'AccountName');
      const startType = safeStr(eventData, 'StartType');
      const svcType = safeStr(eventData, 'ServiceType');

      if (svcName) findings.push(evtxFinding(record, source, 'Service Name', svcName,
        `SERVICE INSTALLED: "${svcName}" was installed — common persistence mechanism.`, 'critical'));
      if (imagePath) findings.push(evtxFinding(record, source, 'Service Image Path', imagePath,
        `SERVICE INSTALLED: Binary/image path "${imagePath}" — verify legitimacy of the executable.`, 'critical'));
      if (accountName) findings.push(evtxFinding(record, source, 'Service Account', accountName,
        'SERVICE INSTALLED: The account under which the service runs.', 'medium'));
      if (startType) findings.push(evtxFinding(record, source, 'Service Start Type', startType === '2' ? '2 (Auto)' : startType === '3' ? '3 (Manual)' : startType,
        'SERVICE INSTALLED: Start type determines when the service launches.', 'medium'));
      if (svcType) findings.push(evtxFinding(record, source, 'Service Type', svcType,
        'SERVICE INSTALLED: Type of service kernel driver, file system, or Win32).', 'info'));
      continue;
    }

    // 4720 — Account creation
    if (eventId === 4720) {
      const targetUser = safeStr(eventData, 'TargetUserName', 'SamAccountName');
      const privileges = safeStr(eventData, 'PrivilegeList', 'Privileges');
      const subjectUser = safeStr(eventData, 'SubjectUserName');

      if (targetUser) findings.push(evtxFinding(record, source, 'Target Account Name', targetUser,
        `ACCOUNT CREATED: New account "${targetUser}" created — check for unauthorized access or backdoor accounts.`, 'critical'));
      if (privileges) findings.push(evtxFinding(record, source, 'Account Privileges', privileges,
        `ACCOUNT CREATED: Account created with privileges: "${privileges}" — elevated privileges may indicate privilege escalation.`, 'high'));
      if (subjectUser) findings.push(evtxFinding(record, source, 'Created By', subjectUser,
        `ACCOUNT CREATED: User "${subjectUser}" created the new account.`, 'medium'));
      continue;
    }

    // Sysmon events (1-30) — only if provider is Sysmon
    const isSysmon = providerName.toLowerCase().includes('sysmon');
    if (eventId >= 1 && eventId <= 30 && isSysmon) {
      const image = safeStr(eventData, 'Image', 'NewProcessName');
      const cmdLine = safeStr(eventData, 'CommandLine');
      const srcIp = safeStr(eventData, 'IpAddress', 'SourceAddress');
      const destIp = safeStr(eventData, 'DestinationIp', 'TargetAddress');
      const user = safeStr(eventData, 'User', 'SubjectUserName');
      const hashes = safeStr(eventData, 'Hashes');
      const targetFn = safeStr(eventData, 'TargetFilename', 'TargetObject', 'PipeName', 'QueryName', 'QueryResults');

      const significanceMap: Record<number, string> = {
        1: 'PROCESS CREATE', 2: 'FILETIME CHANGE (timestomping)', 3: 'NETWORK CONNECT',
        4: 'SERVICE STATE CHANGE', 5: 'PROCESS TERMINATED', 6: 'DRIVER LOADED',
        7: 'IMAGE LOADED (DLL)', 8: 'REMOTE THREAD (injection)', 9: 'PROCESS ACCESS',
        10: 'PROCESS ACCESS', 11: 'FILE CREATE', 12: 'REGISTRY CREATE/DELETE',
        13: 'REGISTRY VALUE SET', 14: 'REGISTRY RENAME', 15: 'FILE STREAM HASH',
        16: 'CONFIG CHANGE', 17: 'PIPE EVENT', 18: 'WMI EVENT', 19: 'DNS QUERY',
        22: 'DNS QUERY', 23: 'FILE DELETE', 25: 'PROCESS TAMPERING',
        26: 'FILE DELETE', 27: 'FILE BLOCK EXECUTABLE', 28: 'FILE BLOCK SHRED', 29: 'FILE BLOCK EXE',
      };

      const label = significanceMap[eventId] || `SYSMON ${eventId}`;
      if (image) findings.push(evtxFinding(record, source, 'Image', image, `SYSMON ${label}: Image/process "${image}".`, 'high'));
      if (cmdLine) findings.push(evtxFinding(record, source, 'CommandLine', cmdLine, `SYSMON ${label}: Command line: ${cmdLine.substring(0, 120)}`, cmdLine.toLowerCase().includes('powershell') || cmdLine.toLowerCase().includes('-enc') ? 'critical' : 'high'));
      if (srcIp) findings.push(evtxFinding(record, source, 'Source IP', srcIp, `SYSMON ${label}: Source IP ${srcIp}.`, 'high'));
      if (destIp) findings.push(evtxFinding(record, source, 'Destination IP', destIp, `SYSMON ${label}: Destination IP ${destIp}.`, 'high'));
      if (user) findings.push(evtxFinding(record, source, 'User', user, `SYSMON ${label}: User "${user}".`, 'medium'));
      if (targetFn) findings.push(evtxFinding(record, source, 'Target', targetFn, `SYSMON ${label}: Target: "${targetFn.substring(0, 120)}"`, 'medium'));
      if (hashes) findings.push(evtxFinding(record, source, 'Hashes', hashes, `SYSMON ${label}: File hashes for threat intel correlation.`, 'info'));

      if (!image && !cmdLine && !srcIp) {
        findings.push(evtxFinding(record, source, `Event ID ${eventId}`,
          `Provider: ${providerName} | Channel: ${channel} | Computer: ${computer}`,
          `Sysmon event ID ${eventId} (${label}) recorded.`, 'medium'));
      }
      continue;
    }

    // Generic event for all others
    {
      const allData = Object.entries(eventData).map(([k, v]) => `${k}: ${v}`).join(' | ') || `Event ID ${eventId} from ${providerName}.`;
      findings.push(evtxFinding(record, source, `Event ID ${eventId}`, allData,
        `Windows Event Log: ${providerName} on ${computer}. Channel: ${channel}.`, 'info'));
    }
  }

  return findings;
}

function generatePrefetchFindings(data: ReturnType<typeof parsePrefetch>, source: string): ForensicFinding[] {
  const findings: ForensicFinding[] = [];
  const refTs = data.lastRunTime !== 'N/A' ? data.lastRunTime : new Date().toISOString();

  findings.push(finding({
    id: safeRandomId(), timestamp: refTs, artifactType: 'prefetch', sourceFile: source,
    extractedField: 'Executable Name', value: data.executableName,
    forensicSignificance: `Prefetch file for "${data.executableName}" proves program execution on this system.`,
    severity: 'high',
  }));

  findings.push(finding({
    id: safeRandomId(), timestamp: refTs, artifactType: 'prefetch', sourceFile: source,
    extractedField: 'Run Count', value: data.runCount.toString(),
    forensicSignificance: `Program has been executed ${data.runCount} times — helps establish usage patterns.`,
    severity: 'medium',
  }));

  for (let i = 0; i < data.runTimestamps.length; i++) {
    findings.push(finding({
      id: safeRandomId(), timestamp: data.runTimestamps[i], artifactType: 'prefetch', sourceFile: source,
      extractedField: i === 0 ? 'Last Run Time' : `Run Time ${i + 1}`,
      value: data.runTimestamps[i],
      forensicSignificance: i === 0
        ? 'Most recent execution timestamp — critical for timeline reconstruction.'
        : `Execution timestamp #${i + 1} — used to establish execution pattern micro-timeline.`,
      severity: i === 0 ? 'high' : 'medium',
    }));
  }

  if (data.prefetchHash) {
    findings.push(finding({
      id: safeRandomId(), timestamp: refTs, artifactType: 'prefetch', sourceFile: source,
      extractedField: 'Prefetch Hash', value: data.prefetchHash,
      forensicSignificance: 'Prefecth hash uniquely identifies the execution path and arguments — can be used for threat intel lookups.',
      severity: 'info',
    }));
  }

  if (data.volumeInformation.length > 0) {
    for (const vol of data.volumeInformation) {
      findings.push(finding({
        id: safeRandomId(), timestamp: refTs, artifactType: 'prefetch', sourceFile: source,
        extractedField: 'Volume Serial', value: vol.serialNumber,
        forensicSignificance: `Volume serial ${vol.serialNumber} identifies the storage device. Path: ${vol.path}`,
        severity: 'medium',
      }));
    }
  }

  if (data.referencedFiles.length > 0) {
    findings.push(finding({
      id: safeRandomId(), timestamp: refTs, artifactType: 'prefetch', sourceFile: source,
      extractedField: 'Referenced Files Count',
      value: `${data.referencedFiles.filter(f => f.includes('\\') || f.includes('/')).length} path(s), ${data.referencedFiles.length} total entries`,
      forensicSignificance: `${data.referencedFiles.length} files referenced — indicates complexity of application and loaded dependencies.`,
      severity: 'info',
    }));
  }

  const suspiciousExts = ['.dll', '.exe', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.hta'];
  for (const file of data.referencedFiles.slice(0, 200)) {
    if (!file.includes('\\') && !file.includes('/')) continue;
    const ext = file.toLowerCase().split('.').pop();
    if (ext && suspiciousExts.some((se) => file.toLowerCase().endsWith(se)) && !file.toLowerCase().includes(data.executableName.toLowerCase())) {
      findings.push(finding({
        id: safeRandomId(), timestamp: refTs, artifactType: 'prefetch', sourceFile: source,
        extractedField: 'Referenced File', value: file,
        forensicSignificance: `Referenced executable/DLL loaded by ${data.executableName} — investigate for supply chain compromise.`,
        severity: 'medium',
      }));
    }
  }
  for (const file of data.referencedFiles.slice(0, 100)) {
    if (file.includes('\\') || file.includes('/')) continue;
    if (suspiciousExts.some((se) => file.toLowerCase().endsWith(se))) {
      findings.push(finding({
        id: safeRandomId(), timestamp: refTs, artifactType: 'prefetch', sourceFile: source,
        extractedField: 'Referenced File (MFT Ref)', value: file,
        forensicSignificance: `Referenced resource tracked by MFT reference — no path available in this prefetch version.`,
        severity: 'info',
      }));
    }
  }

  return findings;
}
