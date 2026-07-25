// ============================================
// Advanced Binary Data Decoder for Steganography
// Production-grade binary data extraction and decoding
// ============================================

export interface DecodedData {
  rawBytes: Uint8Array;
  hexDump: string;
  asciiDump: string;
  base64Data: string;
  binaryData: string;
  decodedStrings: string[];
  detectionResults: DetectionResult[];
}

export interface DetectionResult {
  type: string;
  offset: number;
  length: number;
  description: string;
  confidence: number;
}

export class BinaryDecoder {
  /**
   * Decode binary data with multiple format conversions
   */
  static decodeData(bytes: Uint8Array): DecodedData {
    const rawBytes = bytes;
    const hexDump = this.generateHexDump(bytes);
    const asciiDump = this.generateAsciiDump(bytes);
    const base64Data = this.toBase64(bytes);
    const binaryData = this.toBinaryString(bytes);
    const decodedStrings = this.decodeAsStrings(bytes);
    const detectionResults = this.detectDataPatterns(bytes);
    
    return {
      rawBytes,
      hexDump,
      asciiDump,
      base64Data,
      binaryData,
      decodedStrings,
      detectionResults,
    };
  }

  /**
   * Generate hexadecimal dump view
   */
  static generateHexDump(bytes: Uint8Array): string {
    const lines: string[] = [];
    const bytesPerLine = 16;
    
    for (let offset = 0; offset < bytes.length; offset += bytesPerLine) {
      const lineOffset = offset.toString(16).padStart(8, '0');
      const hexLine: string[] = [];
      const asciiLine: string[] = [];
      
      for (let i = 0; i < bytesPerLine; i++) {
        if (offset + i < bytes.length) {
          hexLine.push(bytes[offset + i].toString(16).padStart(2, '0'));
          const byte = bytes[offset + i];
          if (byte >= 32 && byte <= 126) {
            asciiLine.push(String.fromCharCode(byte));
          } else if (byte === 10) {
            asciiLine.push('↵');
          } else if (byte === 13) {
            asciiLine.push('↲');
          } else {
            asciiLine.push('.');
          }
        } else {
          hexLine.push('  ');
          asciiLine.push(' ');
        }
      }
      
      const hexStr = hexLine.join(' ').toUpperCase();
      const asciiStr = asciiLine.join('');
      lines.push(`  ${lineOffset} | ${hexStr} | ${asciiStr}`);
    }
    
    return lines.join('\n');
  }

  /**
   * Generate ASCII dump view
   */
  static generateAsciiDump(bytes: Uint8Array): string {
    return Array.from(bytes)
      .map(b => (b >= 32 && b <= 126) ? String.fromCharCode(b) : '.')
      .join('');
  }

  /**
   * Convert bytes to Base64
   */
  static toBase64(bytes: Uint8Array): string {
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  /**
   * Convert bytes to binary string
   */
  static toBinaryString(bytes: Uint8Array): string {
    return Array.from(bytes)
      .map(b => b.toString(2).padStart(8, '0'))
      .join(' ');
  }

  /**
   * Try to decode as different string formats
   */
  static decodeAsStrings(bytes: Uint8Array): string[] {
    const strings: string[] = [];
    
    try {
      // UTF-8
      strings.push(new TextDecoder('utf-8').decode(bytes));
    } catch (e) {}
    
    try {
      // UTF-16 LE
      const decoder = new TextDecoder('utf-16le');
      strings.push(decoder.decode(bytes));
    } catch (e) {}
    
    try {
      // UTF-16 BE
      const decoder = new TextDecoder('utf-16be');
      strings.push(decoder.decode(bytes));
    } catch (e) {}
    
    try {
      // Latin-1
      strings.push(new TextDecoder('latin1').decode(bytes));
    } catch (e) {}
    
    try {
      // ASCII
      strings.push(new TextDecoder('ascii').decode(bytes));
    } catch (e) {}
    
    return strings;
  }

  /**
   * Detect common data patterns
   */
  static detectDataPatterns(bytes: Uint8Array): DetectionResult[] {
    const results: DetectionResult[] = [];
    const patterns: Array<{ type: string; signature: Uint8Array; description: string }> = [
      { type: 'UTF-8 BOM', signature: new Uint8Array([0xEF, 0xBB, 0xBF]), description: 'UTF-8 Byte Order Mark' },
      { type: 'PDF', signature: new Uint8Array([0x25, 0x50, 0x44, 0x46]), description: 'PDF Document' },
      { type: 'ZIP', signature: new Uint8Array([0x50, 0x4b, 0x03, 0x04]), description: 'ZIP Archive' },
      { type: 'PNG', signature: new Uint8Array([0x89, 0x50, 0x4e, 0x47]), description: 'PNG Image' },
      { type: 'GZIP', signature: new Uint8Array([0x1f, 0x8b]), description: 'GZIP Archive' },
      { type: 'JAR', signature: new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x00, 0x00]), description: 'JAR Archive' },
      { type: 'JPG', signature: new Uint8Array([0xff, 0xd8, 0xff]), description: 'JPEG Image' },
      { type: 'GIF', signature: new Uint8Array([0x47, 0x49, 0x46]), description: 'GIF Image' },
      { type: 'EXE', signature: new Uint8Array([0x4d, 0x5a]), description: 'Windows EXE' },
      { type: 'ELF', signature: new Uint8Array([0x7f, 0x45, 0x4c, 0x46]), description: 'ELF Executable' },
      { type: 'MACH-O', signature: new Uint8Array([0xfe, 0xed, 0xfa, 0xce, 0x00, 0x00, 0x00, 0x00]), description: 'Mach-O Executable' },
      { type: 'SYMLINK', signature: new Uint8Array([0x2f, 0x62, 0x69, 0x6e, 0x2f, 0x73, 0x79, 0x6d, 0x6c, 0x69, 0x6e, 0x6b]), description: 'Symbolic Link' },
    ];
    
    for (const pattern of patterns) {
      for (let offset = 0; offset < bytes.length - pattern.signature.length; offset++) {
        let match = true;
        for (let i = 0; i < pattern.signature.length; i++) {
          if (bytes[offset + i] !== pattern.signature[i]) {
            match = false;
            break;
          }
        }
        
        if (match) {
          results.push({
            type: pattern.type,
            offset,
            length: pattern.signature.length,
            description: pattern.description,
            confidence: 0.95,
          });
          break;
        }
      }
    }
    
    // Check for printable text regions
    const printableRegions = this.findPrintableRegions(bytes);
    for (const region of printableRegions) {
      results.push({
        type: 'Printable Text',
        offset: region.start,
        length: region.end - region.start,
        description: `Printable text region (${region.length} bytes)`,
        confidence: 0.8,
      });
    }
    
    return results;
  }

  /**
   * Find printable text regions in bytes
   */
  static findPrintableRegions(bytes: Uint8Array): Array<{ start: number; end: number; length: number }> {
    const regions: Array<{ start: number; end: number; length: number }> = [];
    let inRegion = false;
    let regionStart = 0;
    
    for (let i = 0; i < bytes.length; i++) {
      const byte = bytes[i];
      const isPrintable = byte >= 32 && byte <= 126;
      
      if (isPrintable && !inRegion) {
        inRegion = true;
        regionStart = i;
      } else if (!isPrintable && inRegion) {
        inRegion = false;
        regions.push({
          start: regionStart,
          end: i,
          length: i - regionStart,
        });
      }
    }
    
    if (inRegion) {
      regions.push({
        start: regionStart,
        end: bytes.length,
        length: bytes.length - regionStart,
      });
    }
    
    return regions;
  }

  /**
   * Get statistics about the binary data
   */
  static getStatistics(bytes: Uint8Array): {
    zeroCount: number;
    oneCount: number;
    uniqueValues: number;
    mostCommonByte: { value: number; count: number; percentage: number };
    averageByte: number;
    minByte: number;
    maxByte: number;
  } {
    const zeroCount = bytes.filter(b => b === 0).length;
    const oneCount = bytes.filter(b => b === 1).length;
    
    const counts = new Map<number, number>();
    for (const b of bytes) {
      counts.set(b, (counts.get(b) ?? 0) + 1);
    }
    
    const mostCommon = Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1])[0];
    
    let sum = 0;
    for (const b of bytes) {
      sum += b;
    }
    const averageByte = sum / bytes.length;
    
    return {
      zeroCount,
      oneCount,
      uniqueValues: counts.size,
      mostCommonByte: {
        value: mostCommon?.[0] ?? 0,
        count: mostCommon?.[1] ?? 0,
        percentage: ((mostCommon?.[1] ?? 0) / bytes.length * 100),
      },
      averageByte,
      minByte: Math.min(...bytes),
      maxByte: Math.max(...bytes),
    };
  }
}

/**
 * Decode and analyze steganography payload
 */
export function decodeStegoPayload(bytes: Uint8Array): {
  decoded: DecodedData;
  statistics: any;
} {
  return {
    decoded: BinaryDecoder.decodeData(bytes),
    statistics: BinaryDecoder.getStatistics(bytes),
  };
}
