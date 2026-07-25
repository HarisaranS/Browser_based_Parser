/**
 * LZXPRESS Huffman decompression for Windows Prefetch MAM-compressed files.
 * Implements MS-XCA §2.2.4 LZ77+Huffman (XPRESS_HUFF).
 *
 * Format (after 8-byte MAM header):
 *   256 bytes: 512 × 4-bit Huffman code lengths (2 symbols per byte)
 *   Bitstream: 16-bit LE chunks via 32-bit accumulator
 */

const NUM_SYMBOLS = 512;
const MAX_CODE_BITS = 15;
const END_MARKER = 256;

interface TreeNode {
  symbol?: number;
  left?: TreeNode;
  right?: TreeNode;
}

function buildTree(codeLengths: Uint8Array): TreeNode {
  const blCount = new Array(MAX_CODE_BITS + 1).fill(0);
  for (let i = 0; i < NUM_SYMBOLS; i++) {
    const len = codeLengths[i];
    if (len > 0) blCount[len]++;
  }

  const startCode = new Array(MAX_CODE_BITS + 1).fill(0);
  let code = 0;
  for (let bits = 1; bits <= MAX_CODE_BITS; bits++) {
    startCode[bits] = code;
    code = (code + blCount[bits]) << 1;
  }

  const codes: { symbol: number; bits: number; code: number }[] = [];
  for (let sym = 0; sym < NUM_SYMBOLS; sym++) {
    const len = codeLengths[sym];
    if (len > 0) {
      codes.push({ symbol: sym, bits: len, code: startCode[len] });
      startCode[len]++;
    }
  }
  codes.sort((a, b) => a.bits - b.bits || a.symbol - b.symbol);

  const root: TreeNode = {};
  for (const { symbol, bits, code } of codes) {
    let node = root;
    for (let i = bits - 1; i >= 0; i--) {
      const bit = (code >> i) & 1;
      if (bit === 0) {
        if (!node.left) node.left = {};
        node = node.left;
      } else {
        if (!node.right) node.right = {};
        node = node.right;
      }
    }
    node.symbol = symbol;
  }
  return root;
}

function lzxpressHuffmanDecompress(
  compressed: Uint8Array,
  uncompressedSize: number,
): Uint8Array {
  if (compressed.length < 256) throw new Error('Compressed data too small');

  const codeLengths = new Uint8Array(NUM_SYMBOLS);
  for (let i = 0; i < 256; i++) {
    codeLengths[2 * i] = compressed[i] & 0x0f;
    codeLengths[2 * i + 1] = compressed[i] >> 4;
  }

  const tree = buildTree(codeLengths);
  const output = new Uint8Array(uncompressedSize);
  let outPos = 0;
  let srcPos = 256;

  // 32-bit accumulator per MS-XCA
  let accum = 0;
  let extraBits = 16;

  function read16LE(): number {
    if (srcPos + 2 > compressed.length) return 0;
    const v = compressed[srcPos] | (compressed[srcPos + 1] << 8);
    srcPos += 2;
    return v;
  }

  function read8(): number {
    if (srcPos >= compressed.length) return 0;
    return compressed[srcPos++];
  }

  // Initialize: read 32 bits, split as top 16 + extra 16
  function initAccum(): void {
    accum = read16LE();
    accum <<= 16;
    accum |= read16LE();
    extraBits = 16;
  }

  // Consume N bits from top, refilling when needed (per MS-XCA refill logic)
  function consumeBits(n: number): void {
    accum <<= n;
    extraBits -= n;
    if (extraBits < 0) {
      accum |= read16LE() << (-extraBits);
      extraBits += 16;
    }
  }

  function readTopBits(n: number): number {
    return (accum >>> (32 - n)) & ((1 << n) - 1);
  }

  function readBit(): number {
    const bit = readTopBits(1);
    consumeBits(1);
    return bit;
  }

  function readBits(n: number): number {
    if (n === 0) return 0;
    const result = readTopBits(n);
    consumeBits(n);
    return result;
  }

  function decodeSymbol(): number {
    let node = tree;
    if (!node.left && !node.right) return END_MARKER;
    for (let depth = 0; depth <= MAX_CODE_BITS; depth++) {
      const bit = readBit();
      const child = bit === 0 ? node.left : node.right;
      if (!child) return END_MARKER;
      node = child;
      if (node.symbol !== undefined) return node.symbol;
    }
    return END_MARKER;
  }

  initAccum();

  let safety = 0;
  while (outPos < uncompressedSize && safety < uncompressedSize * 3) {
    safety++;
    const symbol = decodeSymbol();
    if (symbol === undefined || symbol === END_MARKER) break;

    if (symbol < END_MARKER) {
      output[outPos++] = symbol;
      continue;
    }

    const matchVal = symbol - END_MARKER;
    let matchLen = (matchVal & 0x0f) + 3;
    const offsetBits = (matchVal >> 4) & 0x0f;

    if (matchLen === 18) {
      let extra = read8();
      if (extra === 0xff) {
        extra = read8() | (read8() << 8);
      }
      matchLen = extra + 18;
    }

    let offset: number;
    if (offsetBits > 0) {
      offset = (1 << offsetBits) + readBits(offsetBits);
    } else {
      offset = 1;
    }

    const src = outPos - offset;
    if (src < 0) break;
    const safeLen = Math.min(matchLen, uncompressedSize - outPos);
    for (let i = 0; i < safeLen; i++) {
      output[outPos++] = output[src + i];
    }
  }

  return output;
}

export function isMAMCompressed(data: ArrayBuffer | Uint8Array): boolean {
  const view = data instanceof Uint8Array ? data : new Uint8Array(data);
  if (view.length < 4) return false;
  return view[0] === 0x4d && view[1] === 0x41 && view[2] === 0x4d && view[3] === 0x04;
}

export function decompressMAM(compressedData: Uint8Array): Uint8Array {
  try {
    if (compressedData.length < 8) return compressedData;
    if (!isMAMCompressed(compressedData)) return compressedData;

    const uncompressedSize =
      compressedData[4] |
      (compressedData[5] << 8) |
      (compressedData[6] << 16) |
      (compressedData[7] << 24);

    if (uncompressedSize <= 0 || uncompressedSize > 100 * 1024 * 1024) {
      return compressedData.slice(8);
    }

    const compressed = compressedData.slice(8);
    return lzxpressHuffmanDecompress(compressed, uncompressedSize);
  } catch {
    return compressedData.slice(8);
  }
}
