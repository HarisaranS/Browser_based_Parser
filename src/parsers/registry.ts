import type { RegistryData, RegistryKey, RegistryValue } from '../types';

const REGF_SIGNATURE = 0x66676572;
const HBIN_SIGNATURE = 0x6E696268;

const REG_TYPES: Record<number, string> = {
  0: 'REG_NONE',
  1: 'REG_SZ',
  2: 'REG_EXPAND_SZ',
  3: 'REG_BINARY',
  4: 'REG_DWORD',
  5: 'REG_DWORD_BIG_ENDIAN',
  6: 'REG_LINK',
  7: 'REG_MULTI_SZ',
  8: 'REG_RESOURCE_LIST',
  9: 'REG_FULL_RESOURCE_DESCRIPTOR',
  10: 'REG_RESOURCE_REQUIREMENTS_LIST',
  11: 'REG_QWORD',
};

const MAX_RECURSION_DEPTH = 32;
const MAX_KEYS = 5000;
const MAX_VALUES_PER_KEY = 500;
const MAX_SUBKEYS = 2000;
const MAX_VALUE_DATA_LENGTH = 1048576;
const MAX_VALUE_DATA_DISPLAY = 256;

function readUint16LE(view: DataView, offset: number): number {
  return view.getUint16(offset, true);
}

function readUint32LE(view: DataView, offset: number): number {
  return view.getUint32(offset, true);
}

function readInt32LE(view: DataView, offset: number): number {
  return view.getInt32(offset, true);
}

function readUint64LE(view: DataView, offset: number): bigint {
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

function readUTF16LE(view: DataView, offset: number, byteLength: number): string {
  const chars = [];
  for (let i = 0; i < byteLength; i += 2) {
    if (offset + i + 1 >= view.byteLength) break;
    const ch = view.getUint16(offset + i, true);
    if (ch === 0) break;
    chars.push(String.fromCharCode(ch));
  }
  return chars.join('');
}

function readRegistryValueName(view: DataView, offset: number, byteLength: number): string {
  if (byteLength <= 0 || offset + byteLength > view.byteLength) return '';
  const limit = Math.min(byteLength, 512);
  for (let i = 1; i < limit; i += 2) {
    if (view.getUint8(offset + i) !== 0) {
      return readASCIIZ(view, offset, byteLength);
    }
  }
  return readUTF16LE(view, offset, byteLength);
}

function readASCIIZ(view: DataView, offset: number, maxLen: number): string {
  const chars = [];
  const safeMaxLen = Math.min(maxLen, 512);
  for (let i = 0; i < safeMaxLen; i++) {
    if (offset + i < 0 || offset + i >= view.byteLength) break;
    const ch = view.getUint8(offset + i);
    if (ch === 0) break;
    chars.push(String.fromCharCode(ch));
  }
  return chars.join('');
}

export function parseRegistry(buffer: ArrayBuffer): RegistryData {
  if (buffer.byteLength < 128) {
    throw new Error('File too small for Registry hive format');
  }

  const view = new DataView(buffer);

  const sig = readUint32LE(view, 0);
  if (sig !== REGF_SIGNATURE) {
    throw new Error('Invalid Registry hive: REGF signature not found');
  }

  const hiveNameRaw = new Uint8Array(buffer, 48, 64);
  const hiveName = readASCIIZ(new DataView(hiveNameRaw.buffer, hiveNameRaw.byteOffset), 0, 64)
    .replace(/\0/g, '');

  // rootOffset at +36 is relative to the first hbin (always at 4096)
  const FIRST_HBIN = 4096;
  const rootCellRelOffset = readUint32LE(view, 36);
  const rootCellAbs = FIRST_HBIN + rootCellRelOffset;

  const keys: RegistryKey[] = [];

  function parseCellLocal(cellOffset: number, pathPrefix: string, depth: number): void {
    if (depth > MAX_RECURSION_DEPTH) return;
    if (keys.length >= MAX_KEYS) return;
    if (cellOffset < FIRST_HBIN || cellOffset + 4 + 76 > view.byteLength) return;

    const cellSizeRaw = readInt32LE(view, cellOffset);
    if (cellSizeRaw >= 0) return; // free cell

    // Cell data starts at cellOffset + 4 (after the 4-byte size field)
    // Per regf spec, nk cell layout (offsets from cell data start):
    //   +0:  Signature "nk" (2 bytes)
    //   +2:  Flags (2 bytes)
    //   +4:  LastWrite (8 bytes, FILETIME)
    //   +12: Access bits (4 bytes)
    //   +16: Parent (4 bytes, cell index)
    //   +20: Number of subkeys (4 bytes)
    //   +24: Number of volatile subkeys (4 bytes)
    //   +28: Subkey list (4 bytes, cell index from hive bin start 4096)
    //   +32: Reserved (4 bytes, always -1)
    //   +36: Number of values (4 bytes)
    //   +40: Value list (4 bytes, cell index from hive bin start 4096)
    //   +44: Security key (4 bytes, cell index)
    //   +48: Class name/reserved (4 bytes)
    //   +52: Max subkey name length (4 bytes)
    //   +56: Max subkey class name length (4 bytes)
    //   +60: Max value name length (4 bytes)
    //   +64: Max value data length (4 bytes)
    //   +68: Workvar (4 bytes)
    //   +72: Key name length (2 bytes)
    //   +74: Class name length (2 bytes)
    //   +76: Key name (variable, ASCII or UTF-16)
    const d = cellOffset + 4;
    if (d + 76 > view.byteLength) return;

    const nkSig = readUint16LE(view, d);
    if (nkSig !== 0x6B6E) return; // 'nk' in LE

    const lastWrite = readUint64LE(view, d + 4);
    const subKeyCount = readUint32LE(view, d + 20);
    const subKeyListCellIdx = readInt32LE(view, d + 28);
    const valueCount = readUint32LE(view, d + 36);
    const valueListCellIdx = readInt32LE(view, d + 40);
    const keyNameLength = readUint16LE(view, d + 72);

    const keyNameAbs = d + 76;
    if (keyNameAbs + keyNameLength > view.byteLength) return;
    const name = readASCIIZ(view, keyNameAbs, keyNameLength);
    const fullKeyPath = pathPrefix ? `${pathPrefix}\\${name}` : name;

    const values: RegistryValue[] = [];

    if (valueListCellIdx > 0 && valueCount > 0 && valueCount <= MAX_VALUES_PER_KEY) {
      const vlAbs = FIRST_HBIN + valueListCellIdx;
      if (vlAbs + 4 + valueCount * 4 <= view.byteLength) {
        const vCount = Math.min(valueCount, MAX_VALUES_PER_KEY);
        for (let v = 0; v < vCount; v++) {
          if (vlAbs + 4 + v * 4 + 4 > view.byteLength) break;
          const vCellIdx = readInt32LE(view, vlAbs + 4 + v * 4);
          if (vCellIdx <= 0) continue;

          const vkAbs = FIRST_HBIN + vCellIdx;
          if (vkAbs + 4 + 22 > view.byteLength) continue;

          const vSig = readUint16LE(view, vkAbs + 4);
          if (vSig !== 0x6B76) continue;

          const vNameLength = readUint16LE(view, vkAbs + 6);
          const vDataLength = readInt32LE(view, vkAbs + 8);
          const vDataCellIdx = readInt32LE(view, vkAbs + 12);
          const vDataType = readUint32LE(view, vkAbs + 16);

          let vName = '(Default)';
          if (vNameLength > 0 && vNameLength <= 512) {
            const vNameAbs = vkAbs + 24;
            if (vNameAbs + vNameLength <= view.byteLength) {
              vName = readRegistryValueName(view, vNameAbs, vNameLength);
            }
          }

          const actualDataLength = Math.min(Math.abs(vDataLength) >>> 0, MAX_VALUE_DATA_LENGTH);
          let vDataStr = '';

          if (vDataLength > 0 && actualDataLength > 0 && vDataCellIdx > 0 && vDataCellIdx < 0x7FFFFFFF) {
            // Data stored in a separate cell
            const dataCellAbs = FIRST_HBIN + vDataCellIdx;
            if (dataCellAbs + 4 <= view.byteLength) {
              const dataAbs = dataCellAbs + 4;
              const safeLen = Math.min(actualDataLength, MAX_VALUE_DATA_DISPLAY);
              if (dataAbs + safeLen <= view.byteLength) {
                switch (vDataType) {
                  case 1: case 2:
                    vDataStr = readUTF16LE(view, dataAbs, safeLen);
                    break;
                  case 4:
                    vDataStr = '0x' + readUint32LE(view, dataAbs).toString(16).toUpperCase().padStart(8, '0');
                    break;
                  case 11:
                    vDataStr = '0x' + readUint64LE(view, dataAbs).toString(16).toUpperCase().padStart(16, '0');
                    break;
                  case 3: default: {
                    if (dataAbs + safeLen <= view.byteLength) {
                      const bytes = new Uint8Array(view.buffer, dataAbs, safeLen);
                      vDataStr = Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join(' ');
                    }
                  }
                }
              }
            }
          } else if (vDataLength < 0 && actualDataLength <= 4) {
            vDataStr = '0x' + (vDataCellIdx >>> 0).toString(16).toUpperCase().padStart(8, '0');
          }

          values.push({ name: vName, type: REG_TYPES[vDataType] || `Unknown(${vDataType})`, data: vDataStr.substring(0, MAX_VALUE_DATA_DISPLAY), size: actualDataLength });
        }
      }
    }

    keys.push({
      path: fullKeyPath,
      lastWriteTimestamp: fileTimeToDate(lastWrite),
      className: '',
      subKeyCount,
      values,
    });

    if (subKeyListCellIdx > 0 && subKeyCount > 0 && subKeyCount <= MAX_SUBKEYS) {
      const skListAbs = FIRST_HBIN + subKeyListCellIdx;
      if (skListAbs + 8 <= view.byteLength) {
        const listSig = readUint16LE(view, skListAbs + 4);
        const count = Math.min(readUint16LE(view, skListAbs + 6), MAX_SUBKEYS);
        const entrySize = (listSig === 0x666C || listSig === 0x686C) ? 8 : 4;
        for (let s = 0; s < count; s++) {
          if (keys.length >= MAX_KEYS) break;
          const entryOff = skListAbs + 8 + s * entrySize;
          if (entryOff + entrySize > view.byteLength) break;
          const childCellIdx = readInt32LE(view, entryOff);
          if (childCellIdx > 0) {
            const childAbs = FIRST_HBIN + childCellIdx;
            if (childAbs < view.byteLength) {
              parseCellLocal(childAbs, fullKeyPath, depth + 1);
            }
          }
        }
      }
    }
  }

  const hbinStart = FIRST_HBIN;
  if (hbinStart + 8 <= view.byteLength) {
    const hbSig = readUint32LE(view, hbinStart);
    if (hbSig === HBIN_SIGNATURE) {
      if (rootCellAbs + 8 <= view.byteLength) {
        parseCellLocal(rootCellAbs, '', 0);
      }
    }
  }

  return {
    hiveName: hiveName || 'Unknown Hive',
    keys,
  };
}
