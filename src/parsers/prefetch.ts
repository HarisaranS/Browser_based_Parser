import type { PrefetchData } from '../types';
import { isMAMCompressed, decompressMAM } from '../utils/lzxpress';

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

function readUTF16LE(view: DataView, offset: number, byteLength: number): string {
  const chars: string[] = [];
  const safeLen = Math.min(byteLength, 600);
  for (let i = 0; i < safeLen; i += 2) {
    if (offset + i + 1 >= view.byteLength) break;
    const ch = view.getUint16(offset + i, true);
    if (ch === 0) break;
    chars.push(String.fromCharCode(ch));
  }
  return chars.join('');
}

/**
 * Prefetch file layout per Microsoft specs:
 *
 * File Header (84 bytes):
 *   +0:   Version (u32)
 *   +4:   Signature "SCCA" (4 bytes)
 *   +8:   Unknown (4 bytes)
 *   +12:  FileSize (u32)
 *   +16:  ExecutableName (60 bytes, UTF-16LE)
 *   +76:  PrefetchHash (u32)
 *   +80:  Unknown (4 bytes)
 *
 * File Info (starting at +84, version-dependent):
 *   v17/v23 layout:
 *   +84:  SectionAOffset (FileReferences, u32)
 *   +88:  SectionACount (u32)
 *   +92:  SectionBOffset (FilenamesStrings, u32)
 *   +96:  SectionBCount (u32)
 *   +100: SectionCOffset (Volumes, u32)
 *   +104: SectionCLength (u32, bytes)
 *   +108: SectionDOffset (u32)
 *   +112: SectionDCount (u32)
 *   +116: SectionDLength (u32)
 *   +120: LastExecTime (FILETIME, u64)
 *   +128: Unknown (8 bytes)
 *   +136: RunCount (u32)
 *
 *   v26 layout (Win8+):
 *   Same as above but timestamps at +120..+184 (8 FILETIME slots)
 *   +192: padding (8 bytes)
 *   +200: Unknown (4 bytes)
 *   +204: Unknown (4 bytes)
 *   +208: RunCount (u32)
 *
 *   v30/v31 layout (Win10+):
 *   Similar to v26, timestamps shifted further
 */
export function parsePrefetch(buffer: ArrayBuffer): PrefetchData {
  let parseBuffer = buffer;
  if (isMAMCompressed(buffer)) {
    const decompressed = decompressMAM(new Uint8Array(buffer));
    if (decompressed.length > 0 && decompressed.length !== buffer.byteLength - 8) {
      parseBuffer = decompressed.buffer.slice(0, decompressed.length) as ArrayBuffer;
    }
  }
  const view = new DataView(parseBuffer);
  const result: PrefetchData = {
    executableName: '',
    runCount: 0,
    lastRunTime: 'N/A',
    fileSize: 0,
    creationTime: 'N/A',
    mftSerialNumber: 0,
    mftFileReference: 0,
    referencedFiles: [],
    volumeInformation: [],
    runTimestamps: [],
    prefetchHash: '',
  };

  if (parseBuffer.byteLength < 84) {
    throw new Error('File too small for Prefetch format');
  }

  // Version at offset 0 (u32 LE), signature at offset 4
  const version = readUint32LE(view, 0);
  const signature = new TextDecoder().decode(new Uint8Array(parseBuffer, 4, 4));
  if (signature !== 'SCCA') {
    throw new Error('Invalid Prefetch file: signature not found');
  }

  result.executableName = readUTF16LE(view, 16, 60);

  try {
    result.fileSize = parseBuffer.byteLength;

    // All versions: File info starts at +84
    // Section offsets are absolute from file start
    const fileRefOffset = readUint32LE(view, 84);
    const fileRefCount = readUint32LE(view, 88);
    const filenamesOffset = readUint32LE(view, 92);
    const filenamesCount = readUint32LE(view, 96);
    const volumeInfoOffset = readUint32LE(view, 100);
    const volumeInfoLength = readUint32LE(view, 104);

    // Version-dependent timestamp and run count offsets
    let lastRunTimeOffset: number;
    let runCountOffset: number;

    if (version >= 30) {
      lastRunTimeOffset = 120;
      runCountOffset = 216;
    } else if (version >= 26) {
      lastRunTimeOffset = 120;
      runCountOffset = 208;
    } else {
      lastRunTimeOffset = 120;
      runCountOffset = 136;
    }

    // Read up to 8 run timestamps
    for (let i = 0; i < 8; i++) {
      try {
        const off = lastRunTimeOffset + i * 8;
        if (off + 8 > view.byteLength) break;
        const ts = readUint64LE(view, off);
        if (ts === 0n) continue;
        const d = fileTimeToDate(ts);
        if (d !== 'N/A') result.runTimestamps.push(d);
      } catch { break; }
    }
    if (result.runTimestamps.length > 0) result.lastRunTime = result.runTimestamps[0];
    if (version >= 26 && result.runTimestamps.length > 1) {
      result.creationTime = result.runTimestamps[result.runTimestamps.length - 1];
    }

    // Prefetch hash at offset 76
    if (view.byteLength >= 80) {
      const hash = readUint32LE(view, 76);
      result.prefetchHash = '0x' + hash.toString(16).toUpperCase().padStart(8, '0');
    }

    // Run count
    if (runCountOffset + 4 <= view.byteLength) {
      result.runCount = readUint32LE(view, runCountOffset);
    }

    // Parse file references
    if (fileRefOffset > 0 && fileRefCount > 0 && fileRefOffset < parseBuffer.byteLength) {
      if (version >= 30) {
        // v30+: Section A contains 32-byte file reference entries (MFT refs, no path strings)
        const entrySize = 32;
        for (let i = 0; i < Math.min(fileRefCount, 5000); i++) {
          const eOff = fileRefOffset + i * entrySize;
          if (eOff + entrySize > parseBuffer.byteLength) break;
          const fileRecNum = readUint32LE(view, eOff);
          const seqNum = readUint32LE(view, eOff + 4);
          if (fileRecNum === 0) continue;
          result.referencedFiles.push(`MFT:${fileRecNum}:${seqNum}`);
        }
      } else {
        // v23/v26: Section B contains length-prefixed UTF-16LE filename strings
        const nameCount = Math.min(filenamesCount, fileRefCount, 5000);
        if (filenamesOffset > 0 && nameCount > 0 && filenamesOffset < parseBuffer.byteLength) {
          let pos = filenamesOffset;
          for (let i = 0; i < nameCount; i++) {
            if (pos + 4 > parseBuffer.byteLength) break;
            const strLen = readUint16LE(view, pos);
            if (strLen === 0 || strLen > 600) break;
            const strBytes = strLen * 2;
            if (pos + 2 + strBytes > parseBuffer.byteLength) break;
            const str = readUTF16LE(view, pos + 2, strBytes);
            if (str) result.referencedFiles.push(str);
            pos += 2 + strBytes;
          }
        }
      }
    }

    // Parse volume information from Section C
    if (volumeInfoOffset > 0 && volumeInfoLength > 0 && volumeInfoOffset < parseBuffer.byteLength) {
      let viPos = volumeInfoOffset;
      const viEnd = Math.min(volumeInfoOffset + volumeInfoLength, parseBuffer.byteLength);
      let entryCount = 0;
      while (viPos + 20 <= viEnd && entryCount < 100) {
        try {
          const deviceNameOffset = readUint16LE(view, viPos);
          const deviceNameLength = readUint16LE(view, viPos + 2);
          const serialNumber = readUint32LE(view, viPos + 8);
          const creationTimestamp = readUint64LE(view, viPos + 12);

          const hi = (serialNumber >>> 16) & 0xffff;
          const lo = serialNumber & 0xffff;
          const serialStr = `${hi.toString(16).toUpperCase().padStart(4, '0')}-${lo.toString(16).toUpperCase().padStart(4, '0')}`;

          let devicePath = '';
          const devNameAbs = viPos + deviceNameOffset;
          if (deviceNameOffset > 0 && deviceNameLength > 0 && devNameAbs + deviceNameLength <= parseBuffer.byteLength) {
            devicePath = readUTF16LE(view, devNameAbs, deviceNameLength);
          }

          result.volumeInformation.push({ serialNumber: serialStr, path: devicePath });
          entryCount++;

          // Advance past this entry (variable size, use 20 as minimum)
          viPos += 20;
        } catch {
          break;
        }
      }
    }
  } catch {
    // Partial parse is fine - return what we have
  }

  return result;
}
