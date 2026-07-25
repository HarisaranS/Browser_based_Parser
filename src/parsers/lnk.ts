import type { LNKData } from '../types';

const HEADER_SIZE_SIGNATURE = 0x0000004C;
const TRACKER_SIGNATURE = 0xA0000003;

function readUint16LE(view: DataView, offset: number): number {
  if (offset + 2 > view.byteLength) throw new RangeError('Out of bounds');
  return view.getUint16(offset, true);
}

function readUint32LE(view: DataView, offset: number): number {
  if (offset + 4 > view.byteLength) throw new RangeError('Out of bounds');
  return view.getUint32(offset, true);
}

function readUint64LE(view: DataView, offset: number): bigint {
  if (offset + 8 > view.byteLength) throw new RangeError('Out of bounds');
  const lo = readUint32LE(view, offset);
  const hi = readUint32LE(view, offset + 4);
  return BigInt(hi) * 0x100000000n + BigInt(lo);
}

function fileTimeToDate(ft: bigint | number): string {
  const n = typeof ft === 'bigint' ? ft : BigInt(ft);
  if (n === 0n) return 'N/A';
  const EPOCH_DIFF = 116444736000000000n;
  const ticks = n - EPOCH_DIFF;
  if (ticks <= 0n) return 'N/A';
  const ms = Number(ticks / 10000n);
  const d = new Date(ms);
  if (isNaN(d.getTime())) return 'N/A';
  return d.toISOString();
}

function readUnicodeString(view: DataView, offset: number, charCount: number): string {
  const safeCount = Math.min(charCount, 600);
  const chars: string[] = [];
  for (let i = 0; i < safeCount; i++) {
    if (offset + i * 2 + 1 >= view.byteLength) break;
    const ch = view.getUint16(offset + i * 2, true);
    if (ch === 0) break;
    chars.push(String.fromCharCode(ch));
  }
  return chars.join('');
}

function readVolumeLabel(view: DataView, offset: number, maxBytes: number): string {
  // Volume labels may be stored as UTF-16LE or packed ASCII by some tools.
  // Check byte pattern: if all bytes at odd positions are 0x00, read as UTF-16LE;
  // otherwise read as ASCII single-byte string.
  const maxCheck = Math.min(Math.floor(Math.max(maxBytes, 0) / 2), 32);
  let hasOddByte = false;
  for (let i = 0; i < maxCheck; i++) {
    if (offset + i * 2 + 1 >= view.byteLength) break;
    if (view.getUint8(offset + i * 2 + 1) !== 0) {
      hasOddByte = true;
      break;
    }
  }
  if (hasOddByte) {
    const chars: string[] = [];
    for (let i = 0; i < maxBytes; i++) {
      if (offset + i >= view.byteLength) break;
      const ch = view.getUint8(offset + i);
      if (ch === 0) break;
      chars.push(String.fromCharCode(ch));
    }
    return chars.join('');
  }
  return readUnicodeString(view, offset, maxCheck);
}

function readAsciiString(view: DataView, offset: number, charCount: number): string {
  const safeCount = Math.min(charCount, 600);
  const chars: string[] = [];
  for (let i = 0; i < safeCount; i++) {
    if (offset + i >= view.byteLength) break;
    const ch = view.getUint8(offset + i);
    if (ch === 0) break;
    chars.push(String.fromCharCode(ch));
  }
  return chars.join('');
}

function formatVolumeSerial(serial: number): string {
  const hi = (serial >>> 16) & 0xffff;
  const lo = serial & 0xffff;
  return `${hi.toString(16).toUpperCase().padStart(4, '0')}-${lo.toString(16).toUpperCase().padStart(4, '0')}`;
}

function extractMacFromGuid(view: DataView, offset: number): string {
  if (offset + 16 > view.byteLength) return '';
  const version = (view.getUint8(offset + 8) >> 4) & 0xf;
  if (version !== 1) return '';
  const mac: string[] = [];
  for (let i = 10; i < 16; i++) {
    mac.push(view.getUint8(offset + i).toString(16).padStart(2, '0'));
  }
  return mac.join(':').toUpperCase();
}

export function parseLNK(buffer: ArrayBuffer): LNKData {
  const view = new DataView(buffer);
  const result: LNKData = {
    targetType: 'Unknown',
    targetPath: '',
    macAddress: 'N/A',
    machineId: 'N/A',
    volumeSerialNumber: 'N/A',
    volumeType: 'N/A',
    creationTime: 'N/A',
    modificationTime: 'N/A',
    accessTime: 'N/A',
    fileSize: 0,
    iconIndex: 0,
    hotKey: 'None',
    commandLineArguments: '',
    workingDirectory: '',
    volumeLabel: '',
  };

  if (buffer.byteLength < 76) {
    throw new Error('File too small for Shell Link format');
  }

  const sig = readUint32LE(view, 0);
  if (sig !== HEADER_SIZE_SIGNATURE) {
    throw new Error('Invalid LNK file: Header size mismatch (expected 0x4C)');
  }

  try {

    const flags = readUint32LE(view, 20);
    const fileAttributes = readUint32LE(view, 24);

    const HAS_LINK_TARGET_ID_LIST = (flags & 0x01) !== 0;
    const HAS_LINK_INFO = (flags & 0x02) !== 0;
    const HAS_NAME = (flags & 0x04) !== 0;
    const HAS_RELATIVE_PATH = (flags & 0x08) !== 0;
    const HAS_WORKING_DIR = (flags & 0x10) !== 0;
    const HAS_COMMAND_LINE_ARGS = (flags & 0x20) !== 0;
    const HAS_ICON_LOCATION = (flags & 0x40) !== 0;
    const HAS_UNICODE_STRINGS = (flags & 0x80) !== 0;

    const hotKey = readUint16LE(view, 64);
    if (hotKey !== 0) {
      const modKey = (hotKey >> 8) & 0xff;
      const keyCode = hotKey & 0xff;
      const mods: string[] = [];
      if (modKey & 0x01) mods.push('SHIFT');
      if (modKey & 0x02) mods.push('CTRL');
      if (modKey & 0x04) mods.push('ALT');
      if (modKey & 0x08) mods.push('EXT');
      result.hotKey = mods.length > 0 ? `${mods.join('+')}+${String.fromCharCode(keyCode)}` : String.fromCharCode(keyCode);
    }

    result.fileSize = (fileAttributes & 0x10) ? 0 : readUint32LE(view, 52);
    if (view.byteLength > 68) {
      result.iconIndex = readUint32LE(view, 56);
    }

    result.creationTime = fileTimeToDate(readUint64LE(view, 28));
    result.modificationTime = fileTimeToDate(readUint64LE(view, 44));
    result.accessTime = fileTimeToDate(readUint64LE(view, 36));

    let offset = 76;

    if (HAS_LINK_TARGET_ID_LIST) {
      const idListSize = readUint16LE(view, offset);
      offset += 2;
      const idListEnd = offset + idListSize;

      while (offset < idListEnd && offset + 2 <= view.byteLength) {
        const itemIdSize = readUint16LE(view, offset);
        if (itemIdSize === 0) { offset += 2; break; }
        offset += 2;
        const itemEnd = offset + itemIdSize;
        if (itemEnd > view.byteLength) break;

        const shellItemType = view.getUint8(offset);
        offset = itemEnd;
      }

      offset = Math.min(idListEnd, view.byteLength);
    }

    if (HAS_LINK_INFO) {
      if (offset + 24 > view.byteLength) {
        return result;
      }

      const linkInfoSize = readUint32LE(view, offset);
      if (linkInfoSize < 28) {
        offset += linkInfoSize;
      } else {
        const linkInfoEnd = Math.min(offset + linkInfoSize, view.byteLength);

        const linkInfoFlags = readUint32LE(view, offset + 8);
        const hasVolumeIdAndLocalBasePath = (linkInfoFlags & 0x01) !== 0;
        const hasCommonNetworkRelativeLink = (linkInfoFlags & 0x02) !== 0;

        if (hasVolumeIdAndLocalBasePath && offset + 16 <= linkInfoEnd) {
          const volumeIdOffset = readUint32LE(view, offset + 12);
          if (volumeIdOffset > 0) {
            const volIdAbs = offset + volumeIdOffset;
            if (volIdAbs + 16 <= linkInfoEnd) {
              const volIdSize = readUint32LE(view, volIdAbs);
              const driveType = readUint32LE(view, volIdAbs + 4);
              const serial = readUint32LE(view, volIdAbs + 8);
              result.volumeSerialNumber = formatVolumeSerial(serial);

              const driveTypes: Record<number, string> = {
                0: 'Unknown', 1: 'No Root Directory', 2: 'Removable', 3: 'Fixed', 4: 'Remote', 5: 'CD-ROM', 6: 'RAM Disk',
              };
              result.volumeType = driveTypes[driveType] || 'Unknown';

              const volIdEnd = Math.min(volIdAbs + volIdSize, linkInfoEnd);
              if (volIdSize >= 16 && volIdAbs + 16 <= volIdEnd) {
                const labelOffset = readUint32LE(view, volIdAbs + 12);
                const labelMaxBytes = volIdEnd - (volIdAbs + labelOffset);
                if (labelOffset > 0 && labelMaxBytes >= 2 && volIdAbs + labelOffset + 2 <= volIdEnd) {
                  result.volumeLabel = readVolumeLabel(view, volIdAbs + labelOffset, labelMaxBytes);
                }
              }
            }
          }
        }

        if (hasVolumeIdAndLocalBasePath && offset + 20 <= linkInfoEnd) {
          const localBasePathOffset = readUint32LE(view, offset + 16);
          if (localBasePathOffset > 0) {
            const lbpAbs = offset + localBasePathOffset;
            if (lbpAbs < linkInfoEnd) {
              const maxLen = linkInfoEnd - lbpAbs;
              const asciiPath = readAsciiString(view, lbpAbs, Math.min(maxLen, 520));
              result.targetPath = asciiPath;
              const linkInfoHeaderSize = readUint32LE(view, offset + 4);
              if (linkInfoHeaderSize >= 0x24) {
                const unicodeOffsetOff = offset + 28;
                if (unicodeOffsetOff + 4 <= linkInfoEnd) {
                  const lbpUnicodeOffset = readUint32LE(view, unicodeOffsetOff);
                  if (lbpUnicodeOffset > 0) {
                    const lbpUnicodeAbs = offset + lbpUnicodeOffset;
                    if (lbpUnicodeAbs < linkInfoEnd) {
                      const unicodeMaxBytes = linkInfoEnd - lbpUnicodeAbs;
                      const unicodePath = readUnicodeString(view, lbpUnicodeAbs, Math.min(Math.floor(unicodeMaxBytes / 2), 520));
                      if (unicodePath) result.targetPath = unicodePath;
                    }
                  }
                }
              }
            }
          }
        }

        if (hasCommonNetworkRelativeLink && offset + 24 <= linkInfoEnd) {
          const cnrlOffset = readUint32LE(view, offset + 20);
          const cnrlAbs = offset + cnrlOffset;
          if (cnrlAbs + 20 <= linkInfoEnd) {
            const cnrlSize = readUint32LE(view, cnrlAbs);
            const cnrlFlags = readUint32LE(view, cnrlAbs + 4);
            const netNameOffset = readUint32LE(view, cnrlAbs + 8);

            if (netNameOffset > 0 && cnrlAbs + netNameOffset < linkInfoEnd) {
              result.targetType = (cnrlFlags & 0x01) !== 0 ? 'Share (UNCFPU)' : 'Share';
            }
          }
        }

        offset = linkInfoEnd;
      }
    }

    if (HAS_UNICODE_STRINGS) {
      if (HAS_NAME && offset + 2 <= view.byteLength) {
        const nameSize = readUint16LE(view, offset) * 2;
        offset += 2;
        offset += nameSize;
      }
      if (HAS_RELATIVE_PATH && offset + 2 <= view.byteLength) {
        const rpSize = readUint16LE(view, offset) * 2;
        offset += 2;
        offset += rpSize;
      }
      if (HAS_WORKING_DIR && offset + 2 <= view.byteLength) {
        const wdSize = readUint16LE(view, offset) * 2;
        offset += 2;
        result.workingDirectory = readUnicodeString(view, offset, wdSize / 2);
        offset += wdSize;
      }
      if (HAS_COMMAND_LINE_ARGS && offset + 2 <= view.byteLength) {
        const claSize = readUint16LE(view, offset) * 2;
        offset += 2;
        result.commandLineArguments = readUnicodeString(view, offset, claSize / 2);
        offset += claSize;
      }
    } else {
      if (HAS_NAME && offset + 2 <= view.byteLength) {
        const nameSize = readUint16LE(view, offset);
        offset += 2;
        offset += nameSize;
      }
      if (HAS_RELATIVE_PATH && offset + 2 <= view.byteLength) {
        const rpSize = readUint16LE(view, offset);
        offset += 2;
        offset += rpSize;
      }
      if (HAS_WORKING_DIR && offset + 2 <= view.byteLength) {
        const wdSize = readUint16LE(view, offset);
        offset += 2;
        result.workingDirectory = readAsciiString(view, offset, wdSize);
        offset += wdSize;
      }
      if (HAS_COMMAND_LINE_ARGS && offset + 2 <= view.byteLength) {
        const claSize = readUint16LE(view, offset);
        offset += 2;
        result.commandLineArguments = readAsciiString(view, offset, claSize);
        offset += claSize;
      }
    }

    if (offset < view.byteLength - 16) {
      let blockSafety = 0;
      while (offset + 16 <= view.byteLength && blockSafety < 50) {
        blockSafety++;
        try {
          const blockSize = readUint32LE(view, offset);
          const blockSignature = readUint32LE(view, offset + 4);
          if (blockSize < 8 || blockSize > view.byteLength - offset) break;

          if (blockSignature === TRACKER_SIGNATURE) {
            const machineIdOffset = offset + 16;
            if (machineIdOffset + 16 <= view.byteLength) {
              result.machineId = readAsciiString(view, machineIdOffset, 16);
            }
            const droidOffset = offset + 32;
            if (droidOffset + 32 <= view.byteLength) {
              const mac = extractMacFromGuid(view, droidOffset);
              if (mac) result.macAddress = mac;
              if (!mac) {
                const birthMac = extractMacFromGuid(view, droidOffset + 16);
                if (birthMac) result.macAddress = birthMac;
              }
            }
            break;
          }

          offset += blockSize;
        } catch {
          break;
        }
      }
    }

    if (!result.targetPath && result.targetType) {
      result.targetPath = result.targetType;
    }
  } catch {
    // Return partial results
  }

  return result;
}
