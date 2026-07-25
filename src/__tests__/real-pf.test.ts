import { describe, it, expect } from 'vitest';
import fs from 'fs';
import path from 'path';
import { isMAMCompressed, decompressMAM } from '../utils/lzxpress';
import { parsePrefetch } from '../parsers/prefetch';
import { parseArtifact, detectFileType } from '../parsers';

describe('Real prefetch file', () => {
  const pfPath = path.resolve('public/150.0.7871.128_CHROME_INSTALL-EF3557FD.pf');
  const raw = fs.readFileSync(pfPath);

  it('detects MAM header', () => {
    expect(isMAMCompressed(new Uint8Array(raw))).toBe(true);
  });

  it('decompresses to SCCA signature', () => {
    // Debug code lengths
    const compressed = new Uint8Array(raw).slice(8);
    const lens = new Uint8Array(512);
    for (let i = 0; i < 256; i++) {
      lens[2*i] = compressed[i] & 0x0f;
      lens[2*i+1] = compressed[i] >> 4;
    }
    let nonZero = 0;
    const dist = new Array(16).fill(0);
    for (let i = 0; i < 512; i++) {
      if (lens[i] > 0) nonZero++;
      dist[lens[i]]++;
    }
    console.log('non-zero code lengths:', nonZero, 'out of 512');
    console.log('code length distribution:', dist.slice(0, 9).join(','), '...', dist.slice(9).join(','));

    const decomp = decompressMAM(new Uint8Array(raw));
    expect(decomp.length).toBeGreaterThan(raw.length);
    console.log('decomp size:', decomp.length);
    console.log('first 32 bytes:', Array.from(decomp.slice(0, 32)).map(b => b.toString(16).padStart(2,'0')).join(' '));
    expect(decomp[4]).toBe(0x53);
    expect(decomp[5]).toBe(0x43);
    expect(decomp[6]).toBe(0x43);
    expect(decomp[7]).toBe(0x41);
    const ver = new DataView(decomp.buffer, 0, 4).getUint32(0, true);
    expect(ver).toBeGreaterThanOrEqual(23);
    expect(ver).toBeLessThanOrEqual(31);
  });

  it('detects file type', () => {
    const buf = raw.buffer.slice(0, raw.byteLength) as ArrayBuffer;
    expect(detectFileType('test.pf', buf)).toBe('prefetch');
  });

  it('parses executable name', () => {
    const buf = raw.buffer.slice(0, raw.byteLength) as ArrayBuffer;
    const result = parsePrefetch(buf);
    expect(result.executableName).toContain('CHROME');
    expect(result.runCount).toBeGreaterThan(0);
  });

  it('finds referenced files', () => {
    const buf = raw.buffer.slice(0, raw.byteLength) as ArrayBuffer;
    const result = parsePrefetch(buf);
    // v31 has MFT references (no path strings)
    console.log('referencedFiles:', result.referencedFiles.length);
    if (result.referencedFiles.length > 0) {
      console.log('first file:', result.referencedFiles[0]);
    }
    expect(result.referencedFiles.length).toBeGreaterThan(0);
  });

  it('finds volume info', () => {
    const buf = raw.buffer.slice(0, raw.byteLength) as ArrayBuffer;
    const result = parsePrefetch(buf);
    expect(result.volumeInformation.length).toBeGreaterThan(0);
    expect(result.volumeInformation[0].serialNumber).toMatch(/[0-9A-F]{4}-[0-9A-F]{4}/);
  });

  it('parseArtifact succeeds', async () => {
    const buf = raw.buffer.slice(0, raw.byteLength) as ArrayBuffer;
    const findings = await parseArtifact(buf, 'prefetch', 'test.pf');
    expect(findings.length).toBeGreaterThan(0);
    expect(findings[0].extractedField).toBe('Executable Name');
  });
});
