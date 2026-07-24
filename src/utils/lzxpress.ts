/**
 * LZXPRESS Huffman decompression utility for Windows Prefetch MAM-compressed files.
 * Implements MS-LZPRESSHUFFMAN specification.
 */

class BitstreamReader {
  private data: Uint8Array;
  private bytePos: number;
  private bitPos: number;

  constructor(data: Uint8Array) {
    this.data = data;
    this.bytePos = 0;
    this.bitPos = 0;
  }

  readBit(): number {
    if (this.bytePos >= this.data.length) return 0;
    const bit = (this.data[this.bytePos] >> (7 - this.bitPos)) & 1;
    this.bitPos++;
    if (this.bitPos >= 8) {
      this.bitPos = 0;
      this.bytePos++;
    }
    return bit;
  }

  readBits(n: number): number {
    let result = 0;
    for (let i = 0; i < n; i++) {
      result = (result << 1) | this.readBit();
    }
    return result;
  }

  hasMore(): boolean {
    return this.bytePos < this.data.length;
  }
}

interface TreeNode {
  symbol?: number;
  left?: TreeNode;
  right?: TreeNode;
}

function buildCanonicalHuffmanTree(
  popCounts: number[],
  symbolsByLength: number[][],
): TreeNode {
  const root: TreeNode = {};

  let code = 0;
  const startCodes: number[] = new Array(16).fill(0);
  for (let bits = 1; bits <= 15; bits++) {
    startCodes[bits] = code;
    code = (code + popCounts[bits]) << 1;
  }

  for (let bits = 1; bits <= 15; bits++) {
    let currentCode = startCodes[bits];
    for (const symbol of symbolsByLength[bits]) {
      let node = root;
      for (let i = bits - 1; i >= 0; i--) {
        const bit = (currentCode >> i) & 1;
        if (bit === 0) {
          if (!node.left) node.left = {};
          node = node.left;
        } else {
          if (!node.right) node.right = {};
          node = node.right;
        }
      }
      node.symbol = symbol;
      currentCode++;
    }
  }

  return root;
}

function decodeSymbol(tree: TreeNode, reader: BitstreamReader): number {
  let node = tree;
  while (node.symbol === undefined) {
    const bit = reader.readBit();
    node = bit === 0 ? node.left! : node.right!;
  }
  return node.symbol;
}

function lzxpressHuffmanDecompress(
  compressed: Uint8Array,
  uncompressedSize: number,
): Uint8Array {
  const output = new Uint8Array(uncompressedSize);
  let pos = 0;
  const reader = new BitstreamReader(compressed);

  const mode = reader.readBit();

  if (mode === 0) {
    while (pos < uncompressedSize && reader.hasMore()) {
      output[pos++] = reader.readBits(8);
    }
  } else {
    const popCounts: number[] = [];
    for (let i = 0; i < 16; i++) {
      popCounts.push(reader.readBits(8));
    }

    const symbolsByLength: number[][] = Array.from({ length: 16 }, () => []);
    for (let len = 0; len < 16; len++) {
      for (let i = 0; i < popCounts[len]; i++) {
        symbolsByLength[len].push(reader.readBits(8));
      }
    }

    const tree = buildCanonicalHuffmanTree(popCounts, symbolsByLength);

    while (pos < uncompressedSize && reader.hasMore()) {
      const symbol = decodeSymbol(tree, reader);

      if (symbol < 256) {
        output[pos++] = symbol;
      } else {
        let matchLen: number;
        if (symbol <= 259) {
          matchLen = (symbol - 256) * 4 + reader.readBits(2) + 2;
        } else {
          matchLen = symbol - 253;
        }
        const distance = reader.readBits(15) + 1;
        const src = pos - distance;
        for (let i = 0; i < matchLen && pos < uncompressedSize; i++) {
          output[pos++] = output[src + i];
        }
      }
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
