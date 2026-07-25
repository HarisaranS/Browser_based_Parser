export interface LSBResult {
  channel: 'R' | 'G' | 'B';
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
  confidence: 'high' | 'medium' | 'low';
  channels: ('R' | 'G' | 'B' | 'A')[];
  signatures: Array<{ offset: number; type: string; description: string; confidence: number }>;
  isBinary: boolean;
  candidates: Array<{
    bytes: Uint8Array;
    channels: string;
    entropy: number;
    signatureCount: number;
    printableRatio: number;
    score: number;
  }>;
}

const MAGIC_SIGNATURES: Array<{ pattern: Uint8Array; type: string; description: string; confidence: number }> = [
  { pattern: new Uint8Array([0x89, 0x50, 0x4e, 0x47]), type: 'PNG', description: 'PNG image', confidence: 0.99 },
  { pattern: new Uint8Array([0xff, 0xd8, 0xff]), type: 'JPEG', description: 'JPEG image', confidence: 0.99 },
  { pattern: new Uint8Array([0x47, 0x49, 0x46]), type: 'GIF', description: 'GIF image', confidence: 0.99 },
  { pattern: new Uint8Array([0x52, 0x61, 0x72, 0x21]), type: 'RAR', description: 'RAR archive', confidence: 0.95 },
  { pattern: new Uint8Array([0x50, 0x4b, 0x03, 0x04]), type: 'ZIP', description: 'ZIP archive', confidence: 0.95 },
  { pattern: new Uint8Array([0x25, 0x50, 0x44, 0x46]), type: 'PDF', description: 'PDF document', confidence: 0.98 },
  { pattern: new Uint8Array([0x1f, 0x8b]), type: 'GZIP', description: 'GZIP archive', confidence: 0.95 },
  { pattern: new Uint8Array([0x42, 0x5a, 0x68]), type: 'BZIP2', description: 'BZIP2 archive', confidence: 0.90 },
  { pattern: new Uint8Array([0x7f, 0x45, 0x4c, 0x46]), type: 'ELF', description: 'ELF executable', confidence: 0.95 },
  { pattern: new Uint8Array([0x4d, 0x5a]), type: 'PE', description: 'PE executable', confidence: 0.95 },
  { pattern: new Uint8Array([0x50, 0x4b, 0x05, 0x06]), type: 'ZIP-EOC', description: 'ZIP End of Central Directory', confidence: 0.95 },
  { pattern: new Uint8Array([0x75, 0x73, 0x74, 0x61, 0x72]), type: 'USTAR', description: 'TAR archive', confidence: 0.90 },
];

interface CandidateResult {
  bytes: Uint8Array;
  channels: string;
  entropy: number;
  signatureCount: number;
  printableRatio: number;
  score: number;
}

function detectSignatures(bytes: Uint8Array): Array<{ offset: number; type: string; description: string; confidence: number }> {
  const signatures: Array<{ offset: number; type: string; description: string; confidence: number }> = [];
  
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
        signatures.push({ offset: i, type: sig.type, description: sig.description, confidence: sig.confidence });
        break;
      }
    }
  }
  
  return signatures;
}

function computeEntropy(data: Uint8Array): number {
  const counts = new Map<number, number>();
  for (const b of data) {
    counts.set(b, (counts.get(b) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / data.length;
    if (p > 0) entropy -= p * Math.log2(p);
  }
  return entropy;
}

function tryDecodeText(bytes: Uint8Array): { text: string; confidence: 'high' | 'medium' | 'low'; printableRatio: number } {
  if (bytes.length === 0) {
    return { text: '', confidence: 'low', printableRatio: 0 };
  }
  
  try {
    // Find the best text segment by trying different starting offsets and lengths
    let bestText = '';
    let bestRatio = 0;
    let bestConfidence: 'high' | 'medium' | 'low' = 'low';
    let bestStartOffset = 0;
    
    // Try different starting offsets (in case there's a BOM or garbage at the start)
    // Focus on early offsets since payloads typically start near the beginning
    const startOffsets = [0, 1, 2, 3, 4, 8, 16, 32, 64];
    
    for (const startOffset of startOffsets) {
      if (startOffset >= bytes.length) continue;
      
      // Try the full remaining length first, then smaller chunks
      const lengths = [
        bytes.length - startOffset, // Full length
        Math.min(4096, bytes.length - startOffset), // Large chunk
        Math.min(2048, bytes.length - startOffset), // Medium chunk
        Math.min(1024, bytes.length - startOffset), // Small chunk
      ].filter(len => len > 0);
      
      const uniqueLengths = [...new Set(lengths)].sort((a, b) => b - a); // Try larger first
      
      for (const len of uniqueLengths) {
        const slice = bytes.slice(startOffset, startOffset + len);
        
        // Try fatal decoding first
        try {
          const decoded = new TextDecoder('utf-8', { fatal: true }).decode(slice);
          const printableCount = Array.from(decoded).filter(c => {
            const code = c.charCodeAt(0);
            return (code >= 32 && code <= 126) || code === 10 || code === 13;
          }).length;
          const printableRatio = printableCount / decoded.length;
          
          // Prioritize longer text with good printable ratio
          // Also prioritize earlier start offsets
          const startPenalty = startOffset * 0.05; // Reduced penalty
          const score = (printableRatio * Math.log(decoded.length + 1)) - startPenalty;
          
          if (score > bestRatio && decoded.length > 2) {
            bestRatio = printableRatio;
            bestText = decoded;
            bestStartOffset = startOffset;
            
            if (printableRatio > 0.85 && decoded.length > 10) {
              bestConfidence = 'high';
            } else if (printableRatio > 0.6 && decoded.length > 4) {
              bestConfidence = 'medium';
            }
          }
        } catch {
          // If fatal decoding fails, try non-fatal with truncation
          try {
            const decoded = new TextDecoder('utf-8', { fatal: false }).decode(slice);
            // Truncate at first replacement character
            const cleanEnd = decoded.indexOf('�');
            const cleanText = cleanEnd >= 0 ? decoded.substring(0, cleanEnd) : decoded;
            
            if (cleanText.length > 2) {
              const printableCount = Array.from(cleanText).filter(c => {
                const code = c.charCodeAt(0);
                return (code >= 32 && code <= 126) || code === 10 || code === 13;
              }).length;
              const printableRatio = printableCount / cleanText.length;
              
              const startPenalty = startOffset * 0.05;
              const score = (printableRatio * Math.log(cleanText.length + 1)) - startPenalty;
              
              if (score > bestRatio) {
                bestRatio = printableRatio;
                bestText = cleanText;
                bestStartOffset = startOffset;
                
                if (printableRatio > 0.85 && cleanText.length > 10) {
                  bestConfidence = 'high';
                } else if (printableRatio > 0.6 && cleanText.length > 4) {
                  bestConfidence = 'medium';
                }
              }
            }
          } catch {
            // Skip
          }
        }
      }
    }
    
    // If we found good text, but it doesn't start at 0, try to prepend from the beginning
    if (bestStartOffset > 0 && bestRatio > 0.6) {
      // Try to find valid text at the beginning
      const prependLength = Math.min(bestStartOffset, 256);
      const prependBytes = bytes.slice(0, prependLength);
      
      // Try different prepend lengths
      for (let pl = prependLength; pl >= 1; pl--) {
        const prependSlice = prependBytes.slice(0, pl);
        try {
          const prependText = new TextDecoder('utf-8', { fatal: true }).decode(prependSlice);
          const prependPrintable = Array.from(prependText).filter(c => {
            const code = c.charCodeAt(0);
            return (code >= 32 && code <= 126) || code === 10 || code === 13;
          }).length;
          const prependRatio = prependPrintable / prependText.length;
          
          if (prependRatio > 0.7 && prependText.length > 1) {
            // Combine prepend text with best text
            const combinedText = prependText + bestText;
            bestText = combinedText;
            break;
          }
        } catch {
          // Skip invalid UTF-8
        }
      }
    }
    
    if (bestRatio > 0.6) {
      return { text: bestText, confidence: bestConfidence, printableRatio: bestRatio };
    }
    
    // Try non-fatal decoding as fallback
    const fallbackDecoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    const fallbackPrintable = Array.from(fallbackDecoded).filter(c => {
      const code = c.charCodeAt(0);
      return (code >= 32 && code <= 126) || code === 10 || code === 13;
    }).length;
    const fallbackRatio = fallbackPrintable / fallbackDecoded.length;
    
    if (fallbackRatio > 0.6 && fallbackDecoded.length > 2) {
      return { 
        text: fallbackDecoded.substring(0, Math.min(fallbackDecoded.length, 4096)), 
        confidence: fallbackRatio > 0.85 ? 'high' : 'medium', 
        printableRatio: fallbackRatio 
      };
    }
    
  } catch {
    // Not valid UTF-8
  }
  
  return { text: '', confidence: 'low', printableRatio: 0 };
}

function scoreCandidate(candidate: { bytes: Uint8Array; entropy: number }): CandidateResult {
  // Find payload boundary first
  const payloadEnd = detectPayloadBoundary(candidate.bytes);
  const payloadBytes = candidate.bytes.slice(0, payloadEnd);
  
  const signatures = detectSignatures(payloadBytes);
  const { printableRatio } = tryDecodeText(payloadBytes);
  
  // Calculate score based on multiple factors
  let score = 0;
  
  // Signature hits are strong indicators
  score += signatures.length * 100;
  
  // Printable text is a good sign
  if (printableRatio > 0.85) {
    score += 50;
  } else if (printableRatio > 0.6) {
    score += 25;
  }
  
  // High entropy suggests binary data (could be encrypted/compressed)
  if (candidate.entropy > 7.5) {
    score += 10;
  }
  
  // Moderate entropy suggests structured data
  if (candidate.entropy > 6 && candidate.entropy < 8) {
    score += 5;
  }
  
  // Shorter payloads with high printable ratio are more likely to be real text
  if (payloadEnd < 1024 && printableRatio > 0.8) {
    score += 15;
  }
  
  return {
    bytes: payloadBytes,
    channels: 'RGB',
    entropy: candidate.entropy,
    signatureCount: signatures.length,
    printableRatio,
    score,
  };
}

function detectPayloadBoundary(bytes: Uint8Array): number {
  // Find the end of the actual payload by looking for:
  // 1. Long runs of zeros (padding) - but be conservative
  // 2. Repeated patterns (garbage)
  // 3. Significant entropy drop
  
  if (bytes.length === 0) return 0;
  
  // Look for the first significant run of zeros (8+ consecutive zeros)
  // Be more conservative - only cut at longer zero runs
  let maxZeroRun = 0;
  let zeroRunStart = 0;
  let currentZeroRun = 0;
  let currentZeroStart = 0;
  
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0) {
      if (currentZeroRun === 0) {
        currentZeroStart = i;
      }
      currentZeroRun++;
    } else {
      if (currentZeroRun > maxZeroRun) {
        maxZeroRun = currentZeroRun;
        zeroRunStart = currentZeroStart;
      }
      currentZeroRun = 0;
    }
  }
  
  // Only cut at significant zero runs (8+ zeros) and not at the very beginning
  if (maxZeroRun >= 8 && zeroRunStart > 64) {
    return zeroRunStart;
  }
  
  // Look for repeated patterns (indicates padding/garbage)
  const patternSize = 16; // Increased from 8
  for (let i = 0; i < bytes.length - patternSize * 2; i++) {
    const pattern = bytes.slice(i, i + patternSize);
    let repeatCount = 0;
    
    for (let j = i + patternSize; j < bytes.length - patternSize; j += patternSize) {
      const nextPattern = bytes.slice(j, j + patternSize);
      if (pattern.every((b, idx) => b === nextPattern[idx])) {
        repeatCount++;
      } else {
        break;
      }
    }
    
    // If we see 5+ repeats of the same 16-byte pattern, that's likely padding
    if (repeatCount >= 5) {
      return i;
    }
  }
  
  // Calculate rolling entropy to find where it drops significantly
  const windowSize = 128; // Increased from 64
  let maxEntropy = 0;
  let maxEntropyStart = 0;
  let entropyDropPoint = bytes.length;
  
  for (let i = 0; i < bytes.length - windowSize; i += windowSize) {
    const window = bytes.slice(i, i + windowSize);
    const entropy = computeEntropy(window);
    
    if (entropy > maxEntropy) {
      maxEntropy = entropy;
      maxEntropyStart = i;
    }
    
    // If entropy drops significantly after max, that's likely the boundary
    if (i > maxEntropyStart && i > 256 && entropy < maxEntropy * 0.3) {
      entropyDropPoint = i;
      break;
    }
  }
  
  if (entropyDropPoint < bytes.length) {
    return entropyDropPoint;
  }
  
  // Default: use all bytes up to a reasonable limit
  // Don't artificially limit - let the text decoder handle it
  return bytes.length;
}

export function computeLSBAnalysis(pixels: Uint8ClampedArray): LSBResult[] {
  const channels: Array<{ channel: 'R' | 'G' | 'B'; offset: number }> = [
    { channel: 'R', offset: 0 },
    { channel: 'G', offset: 1 },
    { channel: 'B', offset: 2 },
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

export function extractLSBData(pixels: Uint8ClampedArray, maxBytes = 65536): ExtractedData {
  const candidates: CandidateResult[] = [];
  
  // Try different channel combinations and bit extraction strategies
  const channelConfigs = [
    { name: 'RGB', count: 3 },
    { name: 'RGBA', count: 4 },
    { name: 'R-only', count: 1, channelMask: [0] },
    { name: 'G-only', count: 1, channelMask: [1] },
    { name: 'B-only', count: 1, channelMask: [2] },
  ];
  
  for (const config of channelConfigs) {
    let bits: number[] = [];
    
    if (config.channelMask) {
      // Extract from specific channels only
      for (let i = 0; i < pixels.length && bits.length < maxBytes * 8; i += 4) {
        for (const c of config.channelMask) {
          bits.push(pixels[i + c] & 1);
        }
      }
    } else {
      // Extract from all specified channels
      for (let i = 0; i < pixels.length && bits.length < maxBytes * 8; i += 4) {
        for (let c = 0; c < config.count; c++) {
          bits.push(pixels[i + c] & 1);
        }
      }
    }
    
    const byteLength = Math.floor(bits.length / 8);
    const bytes = new Uint8Array(byteLength);
    
    for (let i = 0; i < byteLength; i++) {
      let byte = 0;
      for (let j = 0; j < 8; j++) {
        byte = (byte << 1) | bits[i * 8 + j];
      }
      bytes[i] = byte;
    }
    
    const entropy = computeEntropy(bytes);
    const candidate = scoreCandidate({ bytes, entropy });
    candidate.channels = config.name;
    
    candidates.push(candidate);
  }
  
  // Sort by score and pick the best candidate
  candidates.sort((a, b) => b.score - a.score);
  const bestCandidate = candidates[0];
  
  // Detect signatures in the best candidate
  const signatures = detectSignatures(bestCandidate.bytes);
  
  // Try to decode text from the best candidate
  const { text, confidence } = tryDecodeText(bestCandidate.bytes);
  
  // Determine if this is binary data
  const isBinary = bestCandidate.printableRatio < 0.3 && signatures.length === 0 && bestCandidate.entropy > 7;
  
  // Convert to hex
  const hex = Array.from(bestCandidate.bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
  
  return {
    text,
    hex,
    bytes: bestCandidate.bytes,
    byteLength: bestCandidate.bytes.length,
    confidence,
    channels: bestCandidate.channels.split('') as ('R' | 'G' | 'B' | 'A')[],
    signatures,
    isBinary,
    candidates,
  };
}
