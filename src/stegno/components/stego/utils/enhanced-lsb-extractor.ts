// ============================================
// Enhanced LSB Data Extraction with Binary Decoding
// Production-grade steganography data extraction
// ============================================

export interface LSBResult {
  channel: 'R' | 'G' | 'B' | 'A';
  zeroCount: number;
  oneCount: number;
  zeroPercent: number;
  onePercent: number;
  expectedRatio: number;
  deviation: number;
}

export interface ExtractedData {
  text: string;
  hex: string;
  bytes: Uint8Array;
  byteLength: number;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  channels: ('R' | 'G' | 'B' | 'A')[];
  signatures: Array<{ offset: number; type: string; description: string }>;
  readableText: string;
  binaryData: boolean;
}

const MAGIC_SIGNATURES: Array<{ pattern: Uint8Array; type: string; description: string }> = [
  { pattern: new Uint8Array([0x89, 0x50, 0x4e, 0x47]), type: 'PNG', description: 'PNG image' },
  { pattern: new Uint8Array([0xff, 0xd8, 0xff]), type: 'JPEG', description: 'JPEG image' },
  { pattern: new Uint8Array([0x47, 0x49, 0x46]), type: 'GIF', description: 'GIF image' },
  { pattern: new Uint8Array([0x52, 0x61, 0x72, 0x21]), type: 'RAR', description: 'RAR archive' },
  { pattern: new Uint8Array([0x50, 0x4b, 0x03, 0x04]), type: 'ZIP', description: 'ZIP archive' },
  { pattern: new Uint8Array([0x25, 0x50, 0x44, 0x46]), type: 'PDF', description: 'PDF document' },
  { pattern: new Uint8Array([0x1f, 0x8b]), type: 'GZIP', description: 'GZIP archive' },
  { pattern: new Uint8Array([0x42, 0x5a, 0x68]), type: 'BZIP2', description: 'BZIP2 archive' },
  { pattern: new Uint8Array([0x7f, 0x45, 0x4c, 0x46]), type: 'ELF', description: 'ELF executable' },
  { pattern: new Uint8Array([0x4d, 0x5a]), type: 'PE', description: 'PE executable' },
  { pattern: new Uint8Array([0x50, 0x4b, 0x05, 0x06]), type: 'ZIP-EOC', description: 'ZIP End of Central Directory' },
  { pattern: new Uint8Array([0x75, 0x73, 0x74, 0x61, 0x72]), type: 'USTAR', description: 'TAR archive' },
];

function detectSignatures(bytes: Uint8Array): Array<{ offset: number; type: string; description: string }> {
  const signatures: Array<{ offset: number; type: string; description: string }> = [];
  
  for (const sig of MAGIC_SIGNATURES) {
    for (let i = 0; i < bytes.length - sig.pattern.length; i++) {
      let match = true;
      for (let j = 0; j < sig.pattern.length; j++) {
        if (bytes[i + j] !== sig.pattern[j]) {
          match = false;
          break;
        }
      }
      if (match) {
        signatures.push({ offset: i, type: sig.type, description: sig.description });
        break;
      }
    }
  }
  
  return signatures;
}



function tryDecodeText(bytes: Uint8Array): { text: string; confidence: 'HIGH' | 'MEDIUM' | 'LOW' } {
  if (bytes.length === 0) {
    return { text: '', confidence: 'LOW' };
  }
  
  try {
    // Try UTF-8 decoding first
    const decoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    const printableCount = Array.from(decoded).filter(c => {
      const code = c.charCodeAt(0);
      return (code >= 32 && code <= 126) || code === 10 || code === 13;
    }).length;
    const printableRatio = printableCount / decoded.length;
    
    if (printableRatio > 0.85 && decoded.length > 4) {
      return { text: decoded, confidence: 'HIGH' };
    } else if (printableRatio > 0.6 && decoded.length > 4) {
      return { text: decoded, confidence: 'MEDIUM' };
    }
  } catch {
    // Not valid UTF-8
  }
  
  return { text: '', confidence: 'LOW' };
}

export function computeLSBAnalysis(pixels: Uint8ClampedArray): LSBResult[] {
  const channels: Array<{ channel: 'R' | 'G' | 'B' | 'A'; offset: number }> = [
    { channel: 'R', offset: 0 },
    { channel: 'G', offset: 1 },
    { channel: 'B', offset: 2 },
    { channel: 'A', offset: 3 },
  ];

  return channels.map(({ channel, offset }) => {
    let zeroCount = 0;
    let oneCount = 0;
    const total = pixels.length / 4;

    for (let i = 0; i < pixels.length; i += 4) {
      const lsb = pixels[i + offset] & 1;
      if (lsb === 0) {
        zeroCount++;
      } else {
        oneCount++;
      }
    }

    const zeroPercent = total > 0 ? (zeroCount / total) * 100 : 0;
    const onePercent = total > 0 ? (oneCount / total) * 100 : 0;
    const expectedRatio = 50;
    const deviation = Math.abs(zeroPercent - expectedRatio) + Math.abs(onePercent - expectedRatio);

    return {
      channel,
      zeroCount,
      oneCount,
      zeroPercent,
      onePercent,
      expectedRatio,
      deviation,
    };
  });
}

export function extractLSBData(pixels: Uint8ClampedArray): ExtractedData {
  const signatures: Array<{ offset: number; type: string; description: string }> = [];
  const channels: ('R' | 'G' | 'B' | 'A')[] = [];
  
  // Extract from all channels (R, G, B, A)
  const bitArrays: number[][] = [[], [], [], []];
  
  for (let i = 0; i < pixels.length; i += 4) {
    if (pixels[i + 3] < 255) continue; // Skip transparent pixels
    
    for (let c = 0; c < 4; c++) {
      bitArrays[c].push(pixels[i + c] & 1);
    }
  }
  
  // Create byte arrays from each channel
  const channelBytes = bitArrays.map(bits => {
    const bytes = new Uint8Array(Math.ceil(bits.length / 8));
    for (let i = 0; i < bits.length; i += 8) {
      let byte = 0;
      for (let j = 0; j < 8 && i + j < bits.length; j++) {
        byte = (byte << 1) | bits[i + j];
      }
      bytes[i / 8] = byte;
    }
    return bytes;
  });
  
  // Add channels that have data
  const channelMap = ['R', 'G', 'B', 'A'] as const;
  for (let c = 0; c < 4; c++) {
    if (channelBytes[c].length > 0) {
      channels.push(channelMap[c]);
    }
  }
  
  // Detect signatures in all channels
  for (let c = 0; c < 4; c++) {
    const channelSigs = detectSignatures(channelBytes[c]);
    signatures.push(...channelSigs.map(sig => ({
      offset: sig.offset,
      type: sig.type,
      description: sig.description
    })));
  }
  
  // Combine channels with the most significant signatures
  let bestBytes = channelBytes[0];
  let bestScore = signatures.filter(s => s.type !== 'PNG' && s.type !== 'JPEG' && s.type !== 'GIF').length;
  
  for (let c = 1; c < 4; c++) {
    const score = signatures.filter(s => s.type !== 'PNG' && s.type !== 'JPEG' && s.type !== 'GIF').length;
    if (score > bestScore) {
      bestScore = score;
      bestBytes = channelBytes[c];
    }
  }
  
  // Decode text
  const { text, confidence } = tryDecodeText(bestBytes);
  
  // Convert to hex string
  const hex = Array.from(bestBytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
  
  // Check if data is binary
  const binaryData = !text || text.length === 0;
  
  return {
    text,
    hex,
    bytes: bestBytes,
    byteLength: bestBytes.length,
    confidence: confidence as 'HIGH' | 'MEDIUM' | 'LOW',
    channels,
    signatures,
    readableText: text,
    binaryData,
  };
}
