// ============================================
// Binary Signature Detection Module
// Enterprise-grade file format signature detection
// ============================================

import type { EmbeddedSignature } from '../type-defs';

export interface Signature {
  name: string;
  magic: string;
  offset: number;
  description: string;
  confidence: number;
  mimeTypes: string[];
}

const signatures: Signature[] = [
  { name: 'PE Executable', magic: 'MZ', offset: 0, description: 'Portable Executable (Windows EXE/DLL)', confidence: 0.95, mimeTypes: ['application/vnd.ms-executable', 'application/x-dosexec'] },
  { name: 'ELF Binary', magic: '\x7fELF', offset: 0, description: 'Executable and Linkable Format (Linux)', confidence: 0.95, mimeTypes: ['application/x-executable', 'application/x-object'] },
  { name: 'Mach-O Binary', magic: 'CFERD', offset: 0, description: 'Mach-O (macOS)', confidence: 0.95, mimeTypes: ['application/octet-stream'] },
  { name: 'ZIP Archive', magic: 'PK\x03\x04', offset: 0, description: 'ZIP compressed archive', confidence: 0.95, mimeTypes: ['application/zip', 'application/x-zip-compressed'] },
  { name: 'GZIP Archive', magic: '\x1f\x8b', offset: 0, description: 'GZIP compressed archive', confidence: 0.95, mimeTypes: ['application/gzip', 'application/x-gzip'] },
  { name: 'PDF Document', magic: '%PDF-', offset: 0, description: 'PDF document', confidence: 0.98, mimeTypes: ['application/pdf'] },
  { name: '7Z Archive', magic: '7z\xbc\xaf\x27\x1c', offset: 0, description: '7-Zip archive', confidence: 0.90, mimeTypes: ['application/x-7z-compressed'] },
  { name: 'TAR Archive', magic: 'ustar', offset: 0, description: 'TAR archive', confidence: 0.90, mimeTypes: ['application/x-tar'] },
  { name: 'XZ Compressed', magic: '\xfd7zXZ\x00', offset: 0, description: 'XZ compressed file', confidence: 0.90, mimeTypes: ['application/x-xz'] },
  { name: 'BZ2 Compressed', magic: 'BZh', offset: 0, description: 'BZIP2 compressed file', confidence: 0.90, mimeTypes: ['application/x-bzip2'] },
  { name: 'JAR Archive', magic: 'PK\x03\x04', offset: 0, description: 'JAR (Java Archive)', confidence: 0.90, mimeTypes: ['application/java-archive'] },
  { name: 'WAR Archive', magic: 'PK\x03\x04', offset: 0, description: 'WAR (Web Archive)', confidence: 0.90, mimeTypes: ['application/java-archive'] },
  { name: 'EXE File', magic: 'MZ', offset: 0, description: 'DOS/Windows EXE', confidence: 0.95, mimeTypes: ['application/vnd.ms-executable'] },
  { name: 'DLL File', magic: 'MZ', offset: 0, description: 'Dynamic Link Library', confidence: 0.95, mimeTypes: ['application/vnd.ms-executable'] },
  { name: 'SO Library', magic: '\x7fELF', offset: 0, description: 'Shared Library (Linux)', confidence: 0.95, mimeTypes: ['application/x-sharedlib'] },
  { name: 'DYLIB', magic: 'struct mach_header_64', offset: 0, description: 'Dynamic Library (macOS)', confidence: 0.95, mimeTypes: ['application/octet-stream'] },
  { name: 'PNG Image', magic: '\x89PNG\r\n\x1a\n', offset: 0, description: 'PNG image file', confidence: 0.99, mimeTypes: ['image/png'] },
  { name: 'JPG Image', magic: '\xff\xd8\xff', offset: 0, description: 'JPEG image file', confidence: 0.99, mimeTypes: ['image/jpeg'] },
  { name: 'GIF Image', magic: 'GIF8', offset: 0, description: 'GIF image file', confidence: 0.99, mimeTypes: ['image/gif'] },
];

export class SignatureDetector {
  private extractedData: Uint8Array;
  private length: number;

  constructor(data: Uint8Array) {
    this.extractedData = data;
    this.length = data.length;
  }

  /**
   * Detect signatures in extracted data
   */
  detectSignatures(): EmbeddedSignature[] {
    const detectedSignatures: EmbeddedSignature[] = [];

    for (const sig of signatures) {
      const match = this.findSignature(sig.magic, sig.offset);
      if (match) {
detectedSignatures.push({
           type: this.detectTypeFromMime(sig.mimeTypes[0]),
           offset: match.offset,
           description: sig.description,
           confidence: match.confidence * sig.confidence,
           length: sig.mimeTypes.includes('application/pdf') ? match.length : undefined,
         });
      }
    }

    return detectedSignatures;
  }

  /**
   * Find a specific signature in the data
   */
  private findSignature(magic: string, _offset: number): { offset: number; confidence: number; length?: number } | null {
    const magicBytes = this.stringToBytes(magic);
    const searchStart = Math.min(_offset, this.length - magicBytes.length);
    
    for (let i = searchStart; i <= this.length - magicBytes.length; i++) {
      let match = true;
      for (let j = 0; j < magicBytes.length; j++) {
        if (this.extractedData[i + j] !== magicBytes[j]) {
          match = false;
          break;
        }
      }

      if (match) {
        return {
          offset: i,
          confidence: this.calculateConfidence(magicBytes.length),
          length: magicBytes.length,
        };
      }
    }

    return null;
  }

  /**
   * Convert string to bytes
   */
  private stringToBytes(str: string): number[] {
    const bytes: number[] = [];
    for (let i = 0; i < str.length; i++) {
      bytes.push(str.charCodeAt(i));
    }
    return bytes;
  }

  /**
   * Calculate confidence based on length
   */
  private calculateConfidence(magicLength: number): number {
    let confidence = 0.8;
    
    for (let i = 1; i < magicLength; i++) {
      confidence += 0.02;
    }

    return Math.min(confidence, 0.99);
  }

  /**
   * Map MIME type to signature type
   */
  private detectTypeFromMime(mime: string): EmbeddedSignature['type'] {
    const typeMap: Record<string, EmbeddedSignature['type']> = {
      'application/pdf': 'PDF',
      'application/zip': 'ZIP',
      'application/x-zip-compressed': 'ZIP',
      'application/gzip': 'GZIP',
      'application/x-gzip': 'GZIP',
      'application/x-7z-compressed': '7Z',
      'application/x-tar': 'TAR',
      'application/x-xz': 'XZ',
      'application/x-bzip2': 'BZ2',
      'application/java-archive': 'JAR',
      'application/vnd.ms-executable': 'EXE',
      'application/x-executable': 'ELF',
      'application/x-object': 'ELF',
      'application/x-sharedlib': 'SO',
    };

    return typeMap[mime] || 'UNKNOWN';
  }

  /**
   * Detect if data contains a specific file type
   */
  containsType(type: EmbeddedSignature['type']): boolean {
    return this.detectSignatures().some(sig => sig.type === type);
  }

  /**
   * Get all detected MIME types
   */
  getDetectedMimeTypes(): string[] {
    const detected = this.detectSignatures();
    const mimeTypes = new Set<string>();
    
    for (const sig of signatures) {
      for (const detectedSig of detected) {
        if (detectedSig.type === sig.name) {
          mimeTypes.add(sig.mimeTypes[0]);
        }
      }
    }
    
    return Array.from(mimeTypes);
  }
}
