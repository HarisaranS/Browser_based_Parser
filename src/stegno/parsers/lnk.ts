import { filetimeToISOString } from './filetime';
import type { Finding } from './types';

const LINK_HEADER_SIZE = 0x4c;
const TRACKER_SIGNATURE = 0xa0000003;

const DRIVE_TYPES: Record<number, string> = {
  0: 'Unknown',
  1: 'NoRootDir',
  2: 'Removable',
  3: 'Fixed',
  4: 'Remote',
  5: 'CDROM',
  6: 'RAMDisk',
};

function readASCII(bytes: Uint8Array, offset: number, max = bytes.length - offset): string {
  let end = offset;
  const limit = Math.min(offset + max, bytes.length);
  while (end < limit && bytes[end] !== 0) end++;
  let s = '';
  for (let i = offset; i < end; i++) s += String.fromCharCode(bytes[i]);
  return s;
}

function readUTF16LE(bytes: Uint8Array, offset: number, maxBytes = bytes.length - offset): string {
  const limit = Math.min(offset + maxBytes, bytes.length - (bytes.length % 2));
  let s = '';
  let i = offset;
  while (i + 1 < limit) {
    const code = bytes[i] | (bytes[i + 1] << 8);
    if (code === 0) break;
    s += String.fromCharCode(code);
    i += 2;
  }
  return s;
}

export interface LnkParseResult {
  findings: Finding[];
}

export function parseLnk(buffer: ArrayBuffer, sourceFile: string): Finding[] {
  const bytes = new Uint8Array(buffer);
  const view = new DataView(buffer);

  if (bytes.length < LINK_HEADER_SIZE) {
    throw new Error('File too small to be a valid LNK (ShellLinkHeader is 76 bytes).');
  }

  const headerSize = view.getUint32(0, true);
  if (headerSize !== LINK_HEADER_SIZE) {
    throw new Error(`Invalid LNK header size: expected 0x4C, got 0x${headerSize.toString(16)}.`);
  }

  const linkFlags = view.getUint32(20, true);
  const bit = (b: number) => (linkFlags & (1 << b)) !== 0;

  const hasLinkTargetIDList = bit(0);
  const hasLinkInfo = bit(1);
  const hasName = bit(2);
  const hasRelativePath = bit(3);
  const hasWorkingDir = bit(4);
  const hasArguments = bit(5);
  const hasIconLocation = bit(6);
  const isUnicode = bit(7);

  const creationTime = filetimeToISOString(view.getUint32(28, true), view.getUint32(32, true));
  const accessTime = filetimeToISOString(view.getUint32(36, true), view.getUint32(40, true));
  const writeTime = filetimeToISOString(view.getUint32(44, true), view.getUint32(48, true));

  const findings: Finding[] = [];
  let seq = 0;
  const push = (
    field: string,
    value: string,
    forensicSignificance: string,
    timestamp: string = writeTime,
  ) => {
    if (value === '' ) return;
    const technique =
      field === 'TargetPath' && /cmd\.exe|powershell|wscript|cscript|mshta|rundll32/i.test(value)
        ? 'T1059.003'
        : field === 'AccessTime' ? 'T1204.002'
        : field === 'TargetPath' ? 'T1204.002'
        : field === 'WriteTime' ? 'T1099'
        : field === 'MachineID' ? 'T1078'
        : undefined;
    findings.push({
      id: `lnk-${sourceFile}-${seq++}`,
      artifactType: 'LNK',
      sourceFile,
      timestamp,
      field,
      value,
      forensicSignificance,
      attackTechnique: technique,
    });
  };

  let offset = LINK_HEADER_SIZE;

  // LinkTargetIDList — skip for correct offset advancement.
  if (hasLinkTargetIDList) {
    const idListSize = view.getUint16(offset, true);
    offset += 2 + idListSize;
    if (offset > bytes.length) {
      throw new Error('Truncated LinkTargetIDList.');
    }
  }

  let targetPath = '';
  let driveType = '';
  let driveSerial = '';

  // LinkInfo
  if (hasLinkInfo) {
    const linkInfoStart = offset;
    const linkInfoSize = view.getUint32(linkInfoStart, true);
    const linkInfoHeaderSize = view.getUint32(linkInfoStart + 4, true);
    const volumeIDOffset = view.getUint32(linkInfoStart + 12, true);
    const localBasePathOffset = view.getUint32(linkInfoStart + 16, true);

    if (linkInfoHeaderSize >= 28) {
      // LocalBasePathOffsetUnicode present in the header.
    }

    if (volumeIDOffset > 0 && volumeIDOffset < linkInfoSize) {
      const volStart = linkInfoStart + volumeIDOffset;
      const dt = view.getUint32(volStart + 4, true);
      driveType = `${DRIVE_TYPES[dt] ?? 'Unknown'} (${dt})`;
      const serial = view.getUint32(volStart + 8, true);
      driveSerial = `0x${serial.toString(16).toUpperCase().padStart(8, '0')}`;
    }

    if (localBasePathOffset > 0 && localBasePathOffset < linkInfoSize) {
      targetPath = readASCII(bytes, linkInfoStart + localBasePathOffset);
    }

    // Prefer the Unicode local base path when available and requested.
    if (isUnicode && linkInfoHeaderSize >= 28) {
      const localBasePathOffsetUnicode = view.getUint32(linkInfoStart + 28, true);
      if (localBasePathOffsetUnicode > 0 && localBasePathOffsetUnicode < linkInfoSize) {
        const u = readUTF16LE(bytes, linkInfoStart + localBasePathOffsetUnicode);
        if (u) targetPath = u;
      }
    }

    offset += linkInfoSize;
  }

  // StringData — fixed order, each prefixed by a 2-byte character count.
  const readStringData = (): string => {
    if (offset + 2 > bytes.length) return '';
    const count = view.getUint16(offset, true);
    offset += 2;
    if (isUnicode) {
      const s = readUTF16LE(bytes, offset, count * 2);
      offset += count * 2;
      return s;
    }
    const s = readASCII(bytes, offset, count);
    offset += count;
    return s;
  };

  let nameString = '';
  let relativePath = '';
  let workingDir = '';
  let commandLineArgs = '';

  if (hasName) nameString = readStringData();
  if (hasRelativePath) relativePath = readStringData();
  if (hasWorkingDir) workingDir = readStringData();
  if (hasArguments) commandLineArgs = readStringData();
  if (hasIconLocation) readStringData();

  // Effective target: LocalBasePath (from LinkInfo) may be empty; fall back to relative path.
  const effectiveTarget = targetPath || relativePath || nameString;

  // ExtraData blocks
  let machineID = '';
  while (offset + 8 <= bytes.length) {
    const blockSize = view.getUint32(offset, true);
    if (blockSize === 0) break;
    const blockSignature = view.getUint32(offset + 4, true);
    if (blockSignature === TRACKER_SIGNATURE) {
      // TrackerDataBlock: MachineID is 16 bytes starting at offset + 8.
      machineID = readASCII(bytes, offset + 8, 16).replace(/\0+$/, '');
    }
    offset += blockSize;
  }

  // Emit Findings
  push(
    'TargetPath',
    effectiveTarget,
    'Resolved destination of the shortcut. Reveals which file, binary, or remote share the link launches — central to understanding what the user executed or what was staged.',
  );
  push(
    'CreationTime',
    creationTime,
    'When the LNK file itself was created on disk. Useful for timelining when a shortcut first appeared (e.g., dropped by a USB device).',
    creationTime,
  );
  push(
    'AccessTime',
    accessTime,
    'When the LNK was last opened. A recent access time can confirm the shortcut was actually launched by a user.',
    accessTime,
  );
  push(
    'WriteTime',
    writeTime,
    'When the LNK was last modified. Combined with creation/access times it supports timestomping detection (T1099).',
    writeTime,
  );
  push(
    'DriveType',
    driveType,
    'Volume type hosting the target (e.g., Removable vs. Fixed vs. Remote). A Removable drive type corroborates USB-centric exfiltration scenarios.',
  );
  push(
    'DriveSerialNumber',
    driveSerial,
    'Serial number of the volume hosting the target. Enables correlation of artifacts to a specific physical USB drive across the investigation.',
  );
  push(
    'WorkingDirectory',
    workingDir,
    'Working directory the target runs in. May expose the staging folder used to gather files prior to exfiltration.',
  );
  push(
    'CommandLineArguments',
    commandLineArgs,
    'Arguments passed to the target. Often carries hidden payloads, encoded PowerShell, or script paths used for execution (T1059 / T1027).',
  );
  push(
    'MachineID',
    machineID,
    'NetBIOS name of the originating machine (TrackerDataBlock). Attributes the shortcut to a specific host even after the file is copied to a USB device.',
  );

  return findings;
}
