export class ByteReader {
  static FILETIME_EPOCH_DIFF = 116444736000000000n;

  private view: DataView;
  private _buffer: ArrayBuffer;
  pos: number = 0;

  constructor(buffer: ArrayBuffer) {
    this._buffer = buffer;
    this.view = new DataView(buffer);
  }

  get length(): number {
    return this._buffer.byteLength;
  }

  get buffer(): ArrayBuffer {
    return this._buffer;
  }

  seek(offset: number): void {
    if (offset < 0 || offset > this.length) {
      throw new RangeError(`Seek offset ${offset} out of bounds (0..${this.length})`);
    }
    this.pos = offset;
  }

  tell(): number {
    return this.pos;
  }

  remaining(): number {
    return this.length - this.pos;
  }

  private resolveOffset(offset?: number, advance: number = 0): number {
    if (offset !== undefined) {
      return offset;
    }
    const current = this.pos;
    this.pos += advance;
    return current;
  }

  private checkBounds(offset: number, byteCount: number): void {
    if (offset < 0 || offset + byteCount > this.length) {
      throw new RangeError(
        `Read of ${byteCount} bytes at offset ${offset} exceeds buffer length ${this.length}`
      );
    }
  }

  readUInt8(offset?: number): number {
    const o = this.resolveOffset(offset, 1);
    this.checkBounds(o, 1);
    return this.view.getUint8(o);
  }

  readUInt16LE(offset?: number): number {
    const o = this.resolveOffset(offset, 2);
    this.checkBounds(o, 2);
    return this.view.getUint16(o, true);
  }

  readUInt32LE(offset?: number): number {
    const o = this.resolveOffset(offset, 4);
    this.checkBounds(o, 4);
    return this.view.getUint32(o, true);
  }

  readInt32LE(offset?: number): number {
    const o = this.resolveOffset(offset, 4);
    this.checkBounds(o, 4);
    return this.view.getInt32(o, true);
  }

  readUInt64LE(offset?: number): bigint {
    const o = this.resolveOffset(offset, 8);
    this.checkBounds(o, 8);
    const lo = this.view.getUint32(o, true);
    const hi = this.view.getUint32(o + 4, true);
    return BigInt(hi) * 0x100000000n + BigInt(lo);
  }

  readFILETIME(offset?: number): string {
    const o = this.resolveOffset(offset, 8);
    this.checkBounds(o, 8);
    const lo = this.view.getUint32(o, true);
    const hi = this.view.getUint32(o + 4, true);
    const ft = BigInt(hi) * 0x100000000n + BigInt(lo);
    return ByteReader.fileTimeToDate(ft);
  }

  readUTF16String(offset: number, byteLength: number): string {
    this.checkBounds(offset, byteLength);
    const chars: string[] = [];
    for (let i = 0; i < byteLength; i += 2) {
      const code = this.view.getUint16(offset + i, true);
      if (code === 0) break;
      chars.push(String.fromCharCode(code));
    }
    return chars.join('');
  }

  readFixedASCII(offset: number, length: number): string {
    this.checkBounds(offset, length);
    const bytes = new Uint8Array(this._buffer, offset, length);
    let str = '';
    for (let i = 0; i < length; i++) {
      if (bytes[i] === 0) break;
      str += String.fromCharCode(bytes[i]);
    }
    return str;
  }

  readASCIIZ(offset: number, maxLen: number): string {
    this.checkBounds(offset, maxLen);
    const bytes = new Uint8Array(this._buffer, offset, maxLen);
    let str = '';
    for (let i = 0; i < maxLen; i++) {
      if (bytes[i] === 0) break;
      str += String.fromCharCode(bytes[i]);
    }
    return str;
  }

  readBytes(offset: number, count: number): Uint8Array {
    this.checkBounds(offset, count);
    return new Uint8Array(this._buffer, offset, count);
  }

  readHex(offset: number, count: number): string {
    this.checkBounds(offset, count);
    const bytes = new Uint8Array(this._buffer, offset, count);
    let hex = '';
    for (let i = 0; i < count; i++) {
      hex += bytes[i].toString(16).padStart(2, '0');
    }
    return hex;
  }

  static fileTimeToDate(ft: bigint | number): string {
    const n = typeof ft === 'bigint' ? ft : BigInt(ft);
    const ms = Number((n - ByteReader.FILETIME_EPOCH_DIFF) / 10000n);
    return new Date(ms).toISOString();
  }
}

export default ByteReader;
