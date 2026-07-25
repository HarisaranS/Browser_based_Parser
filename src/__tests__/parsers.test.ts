import { describe, it, expect } from 'vitest';
import { parseLNK } from '../parsers/lnk';
import { parseRegistry } from '../parsers/registry';
import { parseEVTXWasm } from '../parsers/evtx';
import { parsePrefetch } from '../parsers/prefetch';
import { ByteReader } from '../utils/ByteReader';
import { isMAMCompressed } from '../utils/lzxpress';

// ═══════════════════════════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════════════════════════
function u16le(v: number): number[] { return [v & 0xff, (v >> 8) & 0xff]; }
function u32le(v: number): number[] { return [v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >> 24) & 0xff]; }
function u64le(v: number | bigint): number[] {
  const n = BigInt(v);
  return [
    Number(n & 0xffn), Number((n >> 8n) & 0xffn), Number((n >> 16n) & 0xffn), Number((n >> 24n) & 0xffn),
    Number((n >> 32n) & 0xffn), Number((n >> 40n) & 0xffn), Number((n >> 48n) & 0xffn), Number((n >> 56n) & 0xffn),
  ];
}
function ascii(s: string): number[] { return Array.from(s).map(c => c.charCodeAt(0)); }
function utf16le(s: string): number[] {
  const out: number[] = [];
  for (const c of s) { const cp = c.charCodeAt(0); out.push(cp & 0xff, (cp >> 8) & 0xff); }
  return out;
}
function concat(...arrays: number[][]): number[] { return arrays.flat(); }
function toBuffer(arr: number[]): ArrayBuffer {
  const buf = new ArrayBuffer(arr.length);
  new Uint8Array(buf).set(arr);
  return buf;
}

// FILETIME for 2024-06-15T10:30:00.000Z = 133629222000000000
const KNOWN_FT = 133629222000000000n;
const KNOWN_FT_BYTES = u64le(KNOWN_FT);

// ═══════════════════════════════════════════════════════════════
// ByteReader
// ═══════════════════════════════════════════════════════════════
describe('ByteReader', () => {
  it('readUInt8 / readUInt16LE / readUInt32LE / readUInt64LE', () => {
    const data = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09];
    const br = new ByteReader(toBuffer(data));
    expect(br.readUInt8(0)).toBe(0x01);
    expect(br.readUInt16LE(1)).toBe(0x0302);  // bytes [02,03] = 0x0302
    expect(br.readUInt32LE(0)).toBe(0x04030201); // bytes [01,02,03,04]
    expect(br.readUInt64LE(0)).toBe(0x0807060504030201n);
  });

  it('readFILETIME produces correct ISO string', () => {
    const br = new ByteReader(toBuffer([...KNOWN_FT_BYTES]));
    expect(br.readFILETIME(0)).toMatch(/2024-06-15T/);
  });

  it('fileTimeToDate static method', () => {
    const result = ByteReader.fileTimeToDate(Number(KNOWN_FT));
    expect(result).toMatch(/2024/);
  });

  it('readFixedASCII', () => {
    const br = new ByteReader(toBuffer([...ascii('hello'), 0x00, 0xff]));
    expect(br.readFixedASCII(0, 5)).toBe('hello');
    expect(br.readFixedASCII(0, 7)).toBe('hello');
  });

  it('readUTF16String', () => {
    const br = new ByteReader(toBuffer(utf16le('AB')));
    expect(br.readUTF16String(0, 4)).toBe('AB');
  });

  it('readASCIIZ', () => {
    const br = new ByteReader(toBuffer([...ascii('test'), 0x00, 0x42]));
    expect(br.readASCIIZ(0, 6)).toBe('test');
  });

  it('readHex', () => {
    const br = new ByteReader(toBuffer([0xde, 0xad, 0xbe, 0xef]));
    expect(br.readHex(0, 4)).toBe('deadbeef');
  });

  it('seek / tell / remaining', () => {
    const br = new ByteReader(toBuffer([1, 2, 3, 4, 5]));
    expect(br.tell()).toBe(0);
    expect(br.remaining()).toBe(5);
    br.seek(2);
    expect(br.tell()).toBe(2);
    expect(br.remaining()).toBe(3);
  });

  it('bounds checking throws RangeError', () => {
    const br = new ByteReader(toBuffer([1, 2]));
    expect(() => br.readUInt8(5)).toThrow(RangeError);
    expect(() => br.seek(-1)).toThrow(RangeError);
    expect(() => br.seek(3)).toThrow(RangeError);
  });
});

// ═══════════════════════════════════════════════════════════════
// LNK Parser
// ═══════════════════════════════════════════════════════════════
describe('LNK Parser', () => {
  // MS-SHLLINK ShellLinkHeader: 76 bytes
  function buildLNKHeader(flags: number): number[] {
    const h = new Array(76).fill(0);
    // Offset 0: HeaderSize = 0x4C (LE)
    h[0] = 0x4C;
    // Offset 4-19: LinkCLSID = 00021401-0000-0000-C000-000000000046
    h[4]=0x01; h[5]=0x14; h[6]=0x02; h[7]=0x00;
    h[12]=0xC0; h[19]=0x46;
    // Offset 20: LinkFlags
    const lf = u32le(flags);
    h[20] = lf[0]; h[21] = lf[1]; h[22] = lf[2]; h[23] = lf[3];
    return h;
  }

  function setTimestamps(buf: ArrayBuffer, mod: bigint, acc: bigint, cr: bigint) {
    const v = new DataView(buf);
    for (let i = 0; i < 8; i++) v.setUint8(28+i, u64le(cr)[i]);   // CreationTime at offset 28
    for (let i = 0; i < 8; i++) v.setUint8(36+i, u64le(acc)[i]);  // AccessTime at offset 36
    for (let i = 0; i < 8; i++) v.setUint8(44+i, u64le(mod)[i]);  // WriteTime at offset 44
  }

  // Build a valid LinkInfo block per MS-SHLLINK spec:
  // +0:  LinkInfoSize
  // +8:  LinkInfoFlags (bit0=HasVolumeIDAndLocalBasePath)
  // +12: VolumeIDOffset (from LinkInfo start)
  // +16: LocalBasePathOffset (from LinkInfo start)
  // +20: CNRL Offset (0 = not present)
  // +24: CommonPathSuffixOffset (0)
  // +28: VolumeID block (starts at VolumeIDOffset)
  // Per spec: LocalBasePath is ASCII; if HeaderSize >= 0x24,
  // LocalBasePathUnicodeOffset follows at +28.
  function buildLinkInfo(targetAscii: number[], serial: number, targetUtf16?: number[]): number[] {
    const headerSize = targetUtf16 ? 0x24 : 28;
    const volIdSize = 16;
    const volIdOffset = headerSize;
    const lbpOffset = volIdOffset + volIdSize;
    let lbs = targetAscii.concat([0x00]);
    if (targetUtf16) {
      const lbpUnicodeOffset = lbpOffset + lbs.length;
      const lbsUtf16 = targetUtf16.concat([0x00, 0x00]);
      const totalSize = lbpUnicodeOffset + lbsUtf16.length;
      // LinkInfoHeaderSize=0x24 means: fixed 28B header + 4B LocalBasePathUnicodeOffset
      // + 4B reserved/padding = 36B before VolumeID
      return concat(
        u32le(totalSize),         // LinkInfoSize
        u32le(headerSize),        // LinkInfoHeaderSize = 0x24
        u32le(0x01),              // LinkInfoFlags: VolumeIDAndLocalBasePath
        u32le(volIdOffset),       // VolumeIDOffset = 36
        u32le(lbpOffset),         // LocalBasePathOffset = 52
        u32le(0),                 // CNRL Offset
        u32le(0),                 // CommonPathSuffixOffset
        u32le(lbpUnicodeOffset),  // LocalBasePathUnicodeOffset at +28
        [0, 0, 0, 0],            // reserved/padding (4 bytes) to reach headerSize=36
        // VolumeID block (16 bytes):
        u32le(volIdSize),         // VolumeID size
        u32le(3),                 // DriveType = Fixed
        u32le(serial),            // DriveSerialNumber
        u32le(0),                 // VolumeLabelOffset (0 = no label)
        // LocalBasePath (ASCII):
        lbs,
        // LocalBasePathUnicode:
        lbsUtf16,
      );
    } else {
      const totalSize = lbpOffset + lbs.length;
      return concat(
        u32le(totalSize),         // LinkInfoSize
        u32le(headerSize),        // LinkInfoHeaderSize = 28
        u32le(0x01),              // LinkInfoFlags: VolumeIDAndLocalBasePath
        u32le(volIdOffset),       // VolumeIDOffset
        u32le(lbpOffset),         // LocalBasePathOffset
        u32le(0),                 // CNRL Offset
        u32le(0),                 // CommonPathSuffixOffset
        // VolumeID block (16 bytes):
        u32le(volIdSize),         // VolumeID size
        u32le(3),                 // DriveType = Fixed
        u32le(serial),            // DriveSerialNumber
        u32le(0),                 // VolumeLabelOffset (0 = no label)
        // LocalBasePath (ASCII):
        lbs,
      );
    }
  }

  it('rejects files too small', () => {
    expect(() => parseLNK(new ArrayBuffer(10))).toThrow('File too small');
  });

  it('validates HeaderSize (0x4C)', () => {
    const buf = new ArrayBuffer(80);
    new DataView(buf).setUint32(0, 0x00000000, true);
    expect(() => parseLNK(buf)).toThrow('Header size mismatch');
  });

  it('parses target path from LinkInfo (ASCII)', () => {
    const target = 'C:\\Windows\\notepad.exe';
    const tpAscii = ascii(target);
    const flags = 0x02 | 0x80; // HAS_LINK_INFO | HAS_UNICODE_STRINGS
    const header = buildLNKHeader(flags);
    const linkInfo = buildLinkInfo(tpAscii, 0x12345678);
    const buf = toBuffer(concat(header, linkInfo));
    const result = parseLNK(buf);
    expect(result.targetPath).toBe('C:\\Windows\\notepad.exe');
  });

  it('parses target path from LinkInfo (Unicode via LocalBasePathUnicode)', () => {
    const target = 'C:\\Users\\user\\file.pdf';
    const tpAscii = ascii(target);
    const tpUtf16 = utf16le(target);
    const flags = 0x02 | 0x80;
    const header = buildLNKHeader(flags);
    const linkInfo = buildLinkInfo(tpAscii, 0x87654321, tpUtf16);
    const buf = toBuffer(concat(header, linkInfo));
    const result = parseLNK(buf);
    expect(result.targetPath).toBe('C:\\Users\\user\\file.pdf');
  });

  it('parses volume serial from LinkInfo', () => {
    const target = 'C:\\test.exe';
    const tpAscii = ascii(target);
    const flags = 0x02 | 0x80;
    const header = buildLNKHeader(flags);
    const linkInfo = buildLinkInfo(tpAscii, 0xA1B2C3D4);
    const buf = toBuffer(concat(header, linkInfo));
    const result = parseLNK(buf);
    expect(result.volumeSerialNumber).toBe('A1B2-C3D4');
    expect(result.volumeType).toBe('Fixed');
  });

  it('parses timestamps correctly', () => {
    const target = 'C:\\test.exe';
    const tpAscii = ascii(target);
    const flags = 0x02 | 0x80;
    const header = buildLNKHeader(flags);
    const linkInfo = buildLinkInfo(tpAscii, 0x12345678);
    const arr = concat(header, linkInfo);
    const buf = toBuffer(arr);
    setTimestamps(buf, KNOWN_FT, KNOWN_FT, KNOWN_FT);
    const result = parseLNK(buf);
    expect(result.creationTime).toMatch(/2024-06-15/);
    expect(result.modificationTime).toMatch(/2024-06-15/);
    expect(result.accessTime).toMatch(/2024-06-15/);
  });

  it('parses working directory and command line args', () => {
    const target = 'C:\\test.exe';
    const tpAscii = ascii(target);
    // HAS_LINK_INFO | HAS_UNICODE_STRINGS | HAS_WORKING_DIR | HAS_COMMAND_LINE_ARGS
    const flags = 0x02 | 0x80 | 0x10 | 0x20;
    const header = buildLNKHeader(flags);
    const linkInfo = buildLinkInfo(tpAscii, 0x12345678);
    const wd = utf16le('C:\\Temp');
    const cmd = utf16le('/k whoami');
    const wdBlock = concat(u16le(wd.length / 2), wd);
    const cmdBlock = concat(u16le(cmd.length / 2), cmd);
    const buf = toBuffer(concat(header, linkInfo, wdBlock, cmdBlock));
    const result = parseLNK(buf);
    expect(result.workingDirectory).toContain('Temp');
    expect(result.commandLineArguments).toContain('whoami');
  });

  it('returns N/A machineId when no TrackerDataBlock', () => {
    const flags = 0x02 | 0x80;
    const header = buildLNKHeader(flags);
    const linkInfo = buildLinkInfo(ascii('C:\\test.exe'), 0x12345678);
    const buf = toBuffer(concat(header, linkInfo));
    const result = parseLNK(buf);
    expect(result.machineId).toBe('N/A');
  });

  it('does NOT overwrite targetPath with Name StringData', () => {
    const targetPath = 'C:\\real\\target.exe';
    const nameStr = 'some description';
    const tpAscii = ascii(targetPath);
    const nameUtf16 = utf16le(nameStr);
    // HAS_LINK_INFO | HAS_UNICODE_STRINGS | HAS_NAME
    const flags = 0x02 | 0x80 | 0x04;
    const header = buildLNKHeader(flags);
    const linkInfo = buildLinkInfo(tpAscii, 0x12345678, utf16le(targetPath));
    // Name StringData: CountCharacters (u16, includes null term) + UTF-16LE string
    const nameBlock = concat(u16le(nameUtf16.length / 2 + 1), nameUtf16, [0x00, 0x00]);
    const buf = toBuffer(concat(header, linkInfo, nameBlock));
    const result = parseLNK(buf);
    expect(result.targetPath).toBe('C:\\real\\target.exe');
  });

  it('parses machineId from TrackerDataBlock', () => {
    const flags = 0x02 | 0x80;
    const header = buildLNKHeader(flags);
    const linkInfo = buildLinkInfo(ascii('C:\\test.exe'), 0x12345678);

    // TrackerDataBlock (signature 0xA0000003):
    // +0:  BlockSize (u32)
    // +4:  BlockSignature (u32) = 0xA0000003
    // +8:  Reserved (8 bytes)
    // +16: MachineID (16 bytes ASCII)
    // +32: Droid (16 bytes)
    // +48: DroidBirth (16 bytes)
    const machineId = 'DESKTOP-TEST';
    const midBytes = ascii(machineId);
    const trackerSize = 4 + 4 + 8 + 16 + 16 + 16; // = 64
    const trackerBlock = concat(
      u32le(trackerSize),     // BlockSize
      u32le(0xA0000003),      // BlockSignature
      new Array(8).fill(0),   // Reserved (8 bytes)
      midBytes,
      new Array(Math.max(0, 16 - midBytes.length)).fill(0), // pad MachineID to 16
      u64le(0), u64le(0),     // Droid (16 bytes)
      u64le(0), u64le(0),     // DroidBirth (16 bytes)
    );

    const buf = toBuffer(concat(header, linkInfo, trackerBlock));
    const result = parseLNK(buf);
    expect(result.machineId).toBe('DESKTOP-TEST');
  });
});

// ═══════════════════════════════════════════════════════════════
// Registry Parser
// ═══════════════════════════════════════════════════════════════
describe('Registry Parser', () => {
  it('validates REGF signature', () => {
    const buf = new ArrayBuffer(256);
    expect(() => parseRegistry(buf)).toThrow('REGF signature not found');
  });

  it('rejects files too small', () => {
    expect(() => parseRegistry(new ArrayBuffer(64))).toThrow('File too small');
  });

  it('parses hive name from header', () => {
    const size = 8192;
    const buf = new ArrayBuffer(size);
    const v = new DataView(buf);
    v.setUint32(0, 0x66676572, true); // 'regf' (0x72='r',0x65='e',0x67='g',0x66='f')
    const name = 'NTUSER.DAT';
    for (let i = 0; i < name.length; i++) v.setUint8(48 + i, name.charCodeAt(i));
    v.setUint32(36, 0x20, true); // rootKeyCellOffset relative to first hbin
    // HBIN at 4096
    v.setUint32(4096, 0x6E696268, true); // 'hbin'
    v.setUint32(4100, size - 4096, true);
    // Root nk cell at hbin+32 = 4128
    // Cell structure: +0: cellSize(4, negative=allocated), then cell data at +4
    // nk cell data layout per regf spec:
    //   +0:  "nk" signature (u16) = 0x6B6E
    //   +2:  flags (u16)
    //   +4:  lastWrite (u64 FILETIME)
    //   +18: subKeyCount (u32)
    //   +22: volatileSubKeyCount (u32)
    //   +26: subKeyListCellIdx (i32, from hive bin start 4096)
    //   +30: valueCount (u32)
    //   +34: valueListCellIdx (i32)
    //   +62: keyNameLength (u16)
    //   +66: keyName (variable ASCII)
    const c = 4128;
    v.setInt32(c, -(66 + 4), true);     // cellSize (negative = allocated)
    const d = c + 4; // cellDataOffset = 4132
    v.setUint16(d, 0x6B6E, true);       // nk signature
    v.setUint16(d + 2, 0, true);        // flags
    for (let i = 0; i < 8; i++) v.setUint8(d + 4 + i, KNOWN_FT_BYTES[i]); // lastWrite
    v.setUint32(d + 18, 0, true);       // subKeyCount = 0
    v.setUint16(d + 62, 4, true);       // keyNameLength = 4
    v.setUint8(d + 66, 0x52);           // 'R'
    v.setUint8(d + 67, 0x6F);           // 'o'
    v.setUint8(d + 68, 0x6F);           // 'o'
    v.setUint8(d + 69, 0x74);           // 't'

    const result = parseRegistry(buf);
    expect(result.hiveName).toBe('NTUSER.DAT');
  });

  it('parses root key', () => {
    const size = 8192;
    const buf = new ArrayBuffer(size);
    const v = new DataView(buf);
    v.setUint32(0, 0x66676572, true); // 'regf'
    v.setUint32(36, 0x20, true); // rootKeyCellOffset = 32 (hbin+32 = root nk cell)
    v.setUint32(4096, 0x6E696268, true);
    v.setUint32(4100, size - 4096, true);
    const c = 4128;
    v.setInt32(c, -(76 + 4), true);     // cellSize (negative = allocated)
    const d = c + 4; // cellDataOffset = 4132
    v.setUint16(d, 0x6B6E, true);       // nk signature = 0x6B6E
    v.setUint16(d + 2, 0, true);        // flags
    for (let i = 0; i < 8; i++) v.setUint8(d + 4 + i, KNOWN_FT_BYTES[i]); // lastWrite
    v.setUint32(d + 20, 0, true);       // subKeyCount = 0
    v.setUint32(d + 36, 0, true);       // valueCount = 0
    v.setUint16(d + 72, 4, true);       // keyNameLength = 4
    v.setUint8(d + 76, 0x52);           // 'R'
    v.setUint8(d + 77, 0x6F);           // 'o'
    v.setUint8(d + 78, 0x6F);           // 'o'
    v.setUint8(d + 79, 0x74);           // 't'

    const result = parseRegistry(buf);
    expect(result.keys.length).toBe(1);
    expect(result.keys[0].path).toBe('Root');
    expect(result.keys[0].lastWriteTimestamp).toMatch(/2024/);
  });
});



// ═══════════════════════════════════════════════════════════════
// Prefetch Parser
// ═══════════════════════════════════════════════════════════════
describe('Prefetch Parser', () => {
  function buildPrefetch(opts: {
    version?: number;
    exeName?: string;
    runCount?: number;
    lastRunFt?: bigint;
    creationFt?: bigint;
    referencedFiles?: string[];
  } = {}): ArrayBuffer {
    const version = opts.version ?? 23;
    const exeName = opts.exeName ?? 'CMD.EXE';
    const runCount = opts.runCount ?? 150;
    const lastRunFt = opts.lastRunFt ?? KNOWN_FT;
    const creationFt = opts.creationFt ?? KNOWN_FT;
    const referencedFiles = opts.referencedFiles ?? ['\\WINDOWS\\SYSTEM32\\CMD.EXE'];
    const size = 4096;
    const buf = new ArrayBuffer(size);
    const v = new DataView(buf);

    // Prefetch header per MS spec: +0:Version(u32), +4:Signature"SCCA"(4)
    v.setUint32(0, version, true);     // Version at offset 0
    // SCCA signature at offset 4
    v.setUint8(4, 0x53); v.setUint8(5, 0x43); v.setUint8(6, 0x43); v.setUint8(7, 0x41);
    // Exe name at offset 16, 60 bytes UTF-16LE
    for (let i = 0; i < exeName.length && i < 30; i++) {
      v.setUint16(16 + i * 2, exeName.charCodeAt(i), true);
    }

    // File info at offset 84 (per spec):
    // +84: SectionAOffset (FileReferences offset, absolute from file start)
    // +88: SectionACount (number of file references)
    // +92: SectionBOffset (FilenamesStrings offset, absolute)
    // +96: SectionBCount (number of filename strings)
    // +100: SectionCOffset (Volumes offset, absolute)
    // +104: SectionCLength (volume info section length in bytes)
    v.setUint32(84, 400, true);                  // SectionAOffset (file refs - not tested)
    v.setUint32(88, referencedFiles.length, true); // SectionACount
    v.setUint32(92, 256, true);                  // SectionBOffset (filenames strings)
    v.setUint32(96, referencedFiles.length, true); // SectionBCount
    v.setUint32(100, 300, true);                 // SectionCOffset (volumes)
    v.setUint32(104, 80, true);                  // SectionCLength

    // Timestamps and run count at version-dependent offsets:
    // v17/v23: LastExecTime at +120, RunCount at +136
    // v26:     LastExecTime at +120, 8 timestamp slots, RunCount at +208
    // v30+:    LastExecTime at +120, 8 timestamp slots, RunCount at +216
    v.setUint32(120, Number(lastRunFt & 0xFFFFFFFFn), true);
    v.setUint32(124, Number(lastRunFt >> 32n), true);
    // CreationTime at +128 (second slot)
    v.setUint32(128, Number(creationFt & 0xFFFFFFFFn), true);
    v.setUint32(132, Number(creationFt >> 32n), true);
    if (version >= 30) {
      v.setUint32(216, runCount, true);
    } else if (version >= 26) {
      v.setUint32(208, runCount, true);
    } else {
      v.setUint32(136, runCount, true);
    }

    // Volume info at absolute offset 300 (avoids collision with runCount for v26 at +208)
    v.setUint16(300, 20, true);  // deviceNameOffset
    v.setUint16(302, 20, true);  // deviceNameLength
    v.setUint32(308, 0xABCD1234, true); // serial

    // Filename strings at absolute offset 256

    // Filename strings at absolute offset 256
    let pos = 256;
    for (const ref of referencedFiles) {
      v.setUint16(pos, ref.length, true);
      pos += 2;
      for (let i = 0; i < ref.length; i++) {
        v.setUint16(pos + i * 2, ref.charCodeAt(i), true);
      }
      pos += ref.length * 2;
    }
    return buf;
  }

  it('validates SCCA signature', () => {
    expect(() => parsePrefetch(new ArrayBuffer(256))).toThrow('Invalid Prefetch');
  });

  it('rejects files too small', () => {
    expect(() => parsePrefetch(new ArrayBuffer(10))).toThrow('File too small');
  });

  it('parses executable name', () => {
    const result = parsePrefetch(buildPrefetch({ exeName: 'NOTEPAD.EXE' }));
    expect(result.executableName).toContain('NOTEPAD');
  });

  it('parses run count', () => {
    const result = parsePrefetch(buildPrefetch({ runCount: 42 }));
    expect(result.runCount).toBe(42);
  });

  it('parses last run time', () => {
    const result = parsePrefetch(buildPrefetch({ lastRunFt: KNOWN_FT }));
    expect(result.lastRunTime).toMatch(/2024/);
  });

  it('parses creation time (v26+)', () => {
    const result = parsePrefetch(buildPrefetch({ version: 26, creationFt: KNOWN_FT }));
    expect(result.creationTime).toMatch(/2024/);
  });

  it('parses referenced files (all entries)', () => {
    const files = ['\\WINDOWS\\SYSTEM32\\CMD.EXE', '\\WINDOWS\\SYSTEM32\\KERNEL32.DLL'];
    const result = parsePrefetch(buildPrefetch({ referencedFiles: files }));
    expect(result.referencedFiles).toHaveLength(2);
    expect(result.referencedFiles[0]).toBe('\\WINDOWS\\SYSTEM32\\CMD.EXE');
    expect(result.referencedFiles[1]).toBe('\\WINDOWS\\SYSTEM32\\KERNEL32.DLL');
  });

  it('parses volume serial number', () => {
    const result = parsePrefetch(buildPrefetch());
    expect(result.volumeInformation.length).toBeGreaterThanOrEqual(1);
    expect(result.volumeInformation[0].serialNumber).toMatch(/[0-9A-F]{4}-[0-9A-F]{4}/);
  });

  it('handles version 23/26/30', () => {
    for (const v of [23, 26, 30]) {
      const result = parsePrefetch(buildPrefetch({ version: v }));
      expect(result.executableName).toBeTruthy();
    }
  });

  it('handles zero run count', () => {
    const result = parsePrefetch(buildPrefetch({ runCount: 0 }));
    expect(result.runCount).toBe(0);
  });

  it('parses run count for v30', () => {
    const result = parsePrefetch(buildPrefetch({ version: 30, runCount: 77 }));
    expect(result.runCount).toBe(77);
  });

  it('parses volume info with device path', () => {
    const buf = new ArrayBuffer(4096);
    const v = new DataView(buf);
    // Build a minimal v23 prefetch with volume info at offset 300
    v.setUint32(0, 23, true);
    v.setUint8(4, 0x53); v.setUint8(5, 0x43); v.setUint8(6, 0x43); v.setUint8(7, 0x41);
    v.setUint16(16, 0x43, true); // 'C'
    v.setUint32(84, 400, true);   // SectionAOffset
    v.setUint32(92, 256, true);   // SectionBOffset
    v.setUint32(96, 0, true);     // SectionBCount
    v.setUint32(100, 300, true);  // SectionCOffset = 300
    v.setUint32(104, 80, true);   // SectionCLength
    v.setUint32(136, 5, true);    // RunCount at +136
    // Volume entry at +300
    v.setUint16(300, 20, true);   // deviceNameOffset = 20 → name at +320
    v.setUint16(302, 10, true);   // deviceNameLength = 10 bytes
    v.setUint32(308, 0xDEADBEEF, true); // serial
    v.setUint16(320, 0x44, true); // 'D'
    v.setUint16(322, 0x3A, true); // ':'
    v.setUint16(324, 0x5C, true); // '\'
    v.setUint16(326, 0, true);    // null terminator
    const result = parsePrefetch(buf);
    expect(result.volumeInformation.length).toBeGreaterThanOrEqual(1);
    expect(result.volumeInformation[0].serialNumber).toBe('DEAD-BEEF');
  });
});

// ═══════════════════════════════════════════════════════════════
// MAM detection
// ═══════════════════════════════════════════════════════════════
describe('LZXPRESS / MAM', () => {
  it('detects MAM header', () => {
    expect(isMAMCompressed(toBuffer([0x4d, 0x41, 0x4d, 0x04, 0, 0, 0, 0]))).toBe(true);
  });
  it('rejects non-MAM', () => {
    expect(isMAMCompressed(toBuffer([0x53, 0x43, 0x43, 0x41]))).toBe(false);
  });
  it('rejects too-short', () => {
    expect(isMAMCompressed(toBuffer([0x4d, 0x41]))).toBe(false);
  });
});

// ═══════════════════════════════════════════════════════════════
// Magic bytes detection
// ═══════════════════════════════════════════════════════════════
describe('detectFileType', () => {
  it('detects LNK by magic (0x4C at offset 0 LE)', async () => {
    const { detectFileType } = await import('../parsers');
    const buf = toBuffer([0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]);
    expect(detectFileType('test.bin', buf)).toBe('lnk');
  });

  it('detects registry by regf', async () => {
    const { detectFileType } = await import('../parsers');
    const buf = toBuffer([0x72, 0x65, 0x67, 0x66]);
    expect(detectFileType('test.bin', buf)).toBe('registry');
  });

  it('detects EVTX by ElfFile', async () => {
    const { detectFileType } = await import('../parsers');
    const buf = toBuffer([0x45, 0x6C, 0x66, 0x46, 0x69, 0x6C, 0x65, 0x00]);
    expect(detectFileType('test.bin', buf)).toBe('evtx');
  });

  it('detects prefetch by SCCA', async () => {
    const { detectFileType } = await import('../parsers');
    const buf = toBuffer([0x53, 0x43, 0x43, 0x41]);
    expect(detectFileType('test.bin', buf)).toBe('prefetch');
  });

  it('detects MAM prefetch by MAM\\x04', async () => {
    const { detectFileType } = await import('../parsers');
    const buf = toBuffer([0x4D, 0x41, 0x4D, 0x04]);
    expect(detectFileType('test.bin', buf)).toBe('prefetch');
  });

  it('falls back to extension', async () => {
    const { detectFileType } = await import('../parsers');
    expect(detectFileType('test.lnk')).toBe('lnk');
    expect(detectFileType('test.evtx')).toBe('evtx');
    expect(detectFileType('test.pf')).toBe('prefetch');
    expect(detectFileType('test.hiv')).toBe('registry');
    expect(detectFileType('test.png')).toBe('image');
    expect(detectFileType('test.xyz')).toBe('unknown');
  });
});

// ═══════════════════════════════════════════════════════════════
// EVTX WASM JSON parser (parseEVTXWasm)
// ═══════════════════════════════════════════════════════════════
function makeRecord(data: any, overrides?: any) {
  return {
    event_record_id: overrides?.eventRecordId ?? 1,
    timestamp: overrides?.timestamp ?? '2024-06-15T10:30:00.000000Z',
    data: { Event: data },
  };
}

describe('parseEVTXWasm', () => {
  it('parses nested Event.System JSON from evtx crate', () => {
    const mockJson = JSON.stringify([makeRecord({
      System: {
        Provider: { Name: 'Microsoft-Windows-Security-Auditing', Guid: '{54849625-5478-4994-A5BA-3E3B0328C30D}' },
        EventID: 4624,
        Version: 1,
        Level: 0,
        Task: 12544,
        Opcode: 0,
        Keywords: '0x8020000000000000',
        TimeCreated: { SystemTime: '2024-06-15T10:30:00.000000Z' },
        EventRecordID: 12345,
        Correlation: {},
        Execution: { ProcessID: 4, ThreadID: 72 },
        Channel: 'Security',
        Computer: 'DESKTOP-ABC123',
        Security: {},
      },
      EventData: {
        Data: [
          { Name: 'SubjectUserSid', Text: 'S-1-5-18' },
          { Name: 'SubjectUserName', Text: 'SYSTEM' },
          { Name: 'LogonType', Text: '3' },
        ],
      },
    }, { eventRecordId: 12345 })]);

    const result = parseEVTXWasm(mockJson);
    expect(result.records.length).toBe(1);
    const rec = result.records[0];
    expect(rec.eventId).toBe(4624);
    expect(rec.providerName).toBe('Microsoft-Windows-Security-Auditing');
    expect(rec.channel).toBe('Security');
    expect(rec.computer).toBe('DESKTOP-ABC123');
    expect(rec.timestamp).toBe('2024-06-15T10:30:00.000000Z');
    expect(rec.eventRecordId).toBe(12345);
    expect(rec.eventData['SubjectUserName']).toBe('SYSTEM');
    expect(rec.eventData['LogonType']).toBe('3');
  });

  it('extracts EventID from #text when Qualifiers present', () => {
    const mockJson = JSON.stringify([makeRecord({
      System: {
        Provider: { Name: 'Microsoft-Windows-Security-Auditing' },
        EventID: { '#attributes': { Qualifiers: 16384 }, '#text': 4111 },
        TimeCreated: { SystemTime: '2024-01-01T00:00:00Z' },
        Channel: 'Security',
        Computer: 'PC',
        EventRecordID: 1,
      },
      EventData: { Data: [] },
    })]);

    const result = parseEVTXWasm(mockJson);
    expect(result.records[0].eventId).toBe(4111);
  });

  it('handles flat EventData (non-Data array)', () => {
    const mockJson = JSON.stringify([makeRecord({
      System: {
        Provider: { Name: 'Test' },
        EventID: 1,
        TimeCreated: { SystemTime: '2024-01-01T00:00:00Z' },
        Channel: 'Test',
        Computer: 'PC',
        EventRecordID: 1,
      },
      EventData: {
        Image: 'C:\\test.exe',
        CommandLine: 'test --flag',
      },
    })]);

    const result = parseEVTXWasm(mockJson);
    expect(result.records[0].eventData['Image']).toBe('C:\\test.exe');
    expect(result.records[0].eventData['CommandLine']).toBe('test --flag');
  });

  it('skips error records', () => {
    const mockJson = JSON.stringify([
      makeRecord({
        System: { Provider: { Name: 'Good' }, EventID: 1, TimeCreated: { SystemTime: '2024-01-01T00:00:00Z' }, Channel: 'Test', Computer: 'PC', EventRecordID: 1 },
        EventData: { Data: [] },
      }),
      { error: 'parse failed' },
    ]);
    const result = parseEVTXWasm(mockJson);
    expect(result.records.length).toBe(1);
    expect(result.records[0].providerName).toBe('Good');
  });

  it('uses top-level timestamp over System.TimeCreated', () => {
    const mockJson = JSON.stringify([makeRecord({
      System: { Provider: { Name: 'X' }, EventID: 1, TimeCreated: { SystemTime: '2020-01-01T00:00:00Z' }, Channel: 'X', Computer: 'X', EventRecordID: 1 },
      EventData: { Data: [] },
    }, { timestamp: '2025-06-01T00:00:00.000000Z' })]);
    const result = parseEVTXWasm(mockJson);
    expect(result.records[0].timestamp).toBe('2025-06-01T00:00:00.000000Z');
  });

  it('maps Level numbers to names', () => {
    const mockJson = JSON.stringify([makeRecord({
      System: { Provider: { Name: 'X' }, EventID: 1, Level: 2, TimeCreated: { SystemTime: '2024-01-01T00:00:00Z' }, Channel: 'X', Computer: 'X', EventRecordID: 1 },
      EventData: { Data: [] },
    })]);
    const result = parseEVTXWasm(mockJson);
    expect(result.records[0].level).toBe('Error');
  });

  it('produces EVTXData with empty records array for empty input', () => {
    const result = parseEVTXWasm('[]');
    expect(result.records).toEqual([]);
  });
});


