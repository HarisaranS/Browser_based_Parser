// Image format analyzer helper

export interface ImageFormatAnalysis {
  isValid: boolean;
  format: 'PNG' | 'BMP' | 'JPEG' | 'GIF' | 'UNKNOWN';
  metadata: Record<string, any>;
  suspiciousPatterns: string[];
  lsbEntropy: number;
  wholeImageEntropy: number;
  entropyGap: number;
  riskScore: number;
  riskSeverity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  printableStrings: string[];
}

export async function analyzeImageFormat(file: File, imageData: ImageData): Promise<ImageFormatAnalysis> {
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  const extension = file.name.split('.').pop()?.toLowerCase() ?? '';
  
  let format: 'PNG' | 'BMP' | 'JPEG' | 'GIF' | 'UNKNOWN' = 'UNKNOWN';
  let isValid = false;
  const suspiciousPatterns: string[] = [];
  const metadata: Record<string, any> = {
    name: file.name,
    size: file.size,
    type: file.type,
    extension,
  };

  // 1. VALIDATION VIA MAGIC BYTES
  if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4E && bytes[3] === 0x47 && bytes[4] === 0x0D && bytes[5] === 0x0A && bytes[6] === 0x1A && bytes[7] === 0x0A) {
    format = 'PNG';
    isValid = true;
    // Confirm IHDR chunk immediately follows header (offset 8 should be length, offset 12 should be 'IHDR')
    const chunkType = String.fromCharCode(...bytes.slice(12, 16));
    if (chunkType !== 'IHDR') {
      suspiciousPatterns.push('PNG Header mismatch: IHDR chunk does not immediately follow header');
    }
  } else if (bytes[0] === 0x42 && bytes[1] === 0x4D) {
    format = 'BMP';
    isValid = true;
  } else if (bytes[0] === 0xFF && bytes[1] === 0xD8 && bytes[2] === 0xFF) {
    format = 'JPEG';
    isValid = true;
  } else if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38 && (bytes[4] === 0x37 || bytes[5] === 0x39) && bytes[5] === 0x61) {
    format = 'GIF';
    isValid = true;
  }

  if (format === 'UNKNOWN') {
    if (extension === 'png') format = 'PNG';
    else if (extension === 'bmp') format = 'BMP';
    else if (extension === 'jpg' || extension === 'jpeg') format = 'JPEG';
    else if (extension === 'gif') format = 'GIF';
  }

  // 2. METADATA EXTRACTION & STRUCTURAL SCANS
  const textStrings: string[] = [];
  
  if (format === 'PNG') {
    // Parse chunks
    let offset = 8;
    const pngChunks: Array<{ type: string; size: number }> = [];
    const standardChunks = ['IHDR', 'PLTE', 'IDAT', 'IEND', 'tRNS', 'cHRM', 'gAMA', 'iCCP', 'sBIT', 'sRGB', 'text', 'zTXt', 'iTXt', 'bKGD', 'hIST', 'pHYs', 'sPLT', 'tIME'];
    
    while (offset < bytes.length - 8) {
      const length = (bytes[offset] << 24) | (bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3];
      const type = String.fromCharCode(...bytes.slice(offset + 4, offset + 8));
      
      if (!/^[a-zA-Z]{4}$/.test(type)) break; // invalid chunk type
      
      pngChunks.push({ type, size: length });
      
      if (!standardChunks.includes(type)) {
        suspiciousPatterns.push(`Non-standard PNG chunk detected: '${type}' (Size: ${length} bytes)`);
      }

      // Extract metadata from text chunks
      if (type === 'tEXt' || type === 'zTXt' || type === 'iTXt') {
        const chunkData = bytes.slice(offset + 8, offset + 8 + length);
        let key = '';
        let i = 0;
        while (i < chunkData.length && chunkData[i] !== 0) {
          key += String.fromCharCode(chunkData[i]);
          i++;
        }
        textStrings.push(`PNG Text Chunk [${key}]`);
        if (length > 100000) {
          suspiciousPatterns.push(`Oversized PNG text chunk detected: '${key}' (${length} bytes)`);
        }
      }

      offset += 8 + length + 4; // length + type + data + crc
      if (type === 'IEND') break;
    }
    metadata.chunks = pngChunks;

  } else if (format === 'BMP') {
    const bfSize = (bytes[5] << 24) | (bytes[4] << 16) | (bytes[3] << 8) | bytes[2];
    const bfOffBits = (bytes[13] << 24) | (bytes[12] << 16) | (bytes[11] << 8) | bytes[10];
    
    const biWidth = (bytes[21] << 24) | (bytes[20] << 16) | (bytes[19] << 8) | bytes[18];
    const biHeight = (bytes[25] << 24) | (bytes[24] << 16) | (bytes[23] << 8) | bytes[22];
    const biBitCount = (bytes[29] << 8) | bytes[28];
    const biCompression = (bytes[33] << 24) | (bytes[32] << 16) | (bytes[31] << 8) | bytes[30];

    metadata.bfSize = bfSize;
    metadata.bfOffBits = bfOffBits;
    metadata.biCompression = biCompression;
    metadata.biBitCount = biBitCount;

    if (bfSize !== bytes.length) {
      suspiciousPatterns.push(`BMP Size Mismatch: Declared size ${bfSize} bytes, actual size ${bytes.length} bytes`);
    }
    if (biCompression !== 0) {
      suspiciousPatterns.push(`BMP Compression: Non-BI_RGB compression used (Code: ${biCompression})`);
    }

    // Check for appended data
    const rowSize = Math.floor((biBitCount * biWidth + 31) / 32) * 4;
    const expectedPixelArraySize = rowSize * Math.abs(biHeight);
    const expectedTotalSize = bfOffBits + expectedPixelArraySize;
    if (bytes.length > expectedTotalSize + 64) {
      const extraSize = bytes.length - expectedTotalSize;
      suspiciousPatterns.push(`Trailing data detected: ${extraSize} extra bytes appended to end of BMP`);
      // Scan trailing bytes for text
      const trailingBytes = bytes.slice(expectedTotalSize);
      const textDecoder = new TextDecoder();
      const decoded = textDecoder.decode(trailingBytes.slice(0, 1024));
      textStrings.push(`BMP Trailing Text: ${decoded.slice(0, 200)}`);
    }

  } else if (format === 'JPEG') {
    // Walk segments
    let offset = 2;
    let hasEXIF = false;
    let hasComment = false;
    const appSegments: Array<{ marker: string; length: number }> = [];

    while (offset < bytes.length - 1) {
      if (bytes[offset] !== 0xFF) break;
      const marker = bytes[offset + 1];
      if (marker === 0xD9) { // End of Image (EOI)
        // Check for trailing data after EOI
        if (offset + 2 < bytes.length) {
          const trailingCount = bytes.length - (offset + 2);
          suspiciousPatterns.push(`Trailing data detected: ${trailingCount} bytes appended after JPEG EOI marker (FF D9)`);
          const trailingBytes = bytes.slice(offset + 2);
          const decoded = new TextDecoder().decode(trailingBytes.slice(0, 1024));
          textStrings.push(`JPEG Trailing Text: ${decoded.slice(0, 200)}`);
        }
        break;
      }
      if (marker === 0xD8) {
        offset += 2;
        continue;
      }
      
      const segmentLength = (bytes[offset + 2] << 8) | bytes[offset + 3];
      
      if (marker >= 0xE0 && marker <= 0xEF) { // APPn markers
        const name = `APP${marker - 0xE0}`;
        appSegments.push({ marker: name, length: segmentLength });
        if (marker === 0xE1) hasEXIF = true;
        if (marker >= 0xE3 && segmentLength > 10000) {
          suspiciousPatterns.push(`Suspicious large APP segment: ${name} (${segmentLength} bytes)`);
        }
      } else if (marker === 0xFE) { // COM segment (Comment)
        hasComment = true;
        const commentBytes = bytes.slice(offset + 4, offset + 2 + segmentLength);
        const commentText = new TextDecoder().decode(commentBytes);
        metadata.comment = commentText;
        textStrings.push(`JPEG Comment: ${commentText}`);
      }

      offset += 2 + segmentLength;
    }

    metadata.hasEXIF = hasEXIF;
    metadata.hasComment = hasComment;
    metadata.appSegments = appSegments;

  } else if (format === 'GIF') {
    // Basic screen descriptor
    const gctFlag = (bytes[10] & 0x80) !== 0;
    const gctSize = 2 << (bytes[10] & 0x07);

    metadata.gctFlag = gctFlag;
    metadata.gctSize = gctFlag ? gctSize : 0;

    // Count frames and comments
    let offset = 13 + (gctFlag ? gctSize * 3 : 0);
    let frames = 0;
    let hiddenFrames = 0;

    while (offset < bytes.length) {
      const introducer = bytes[offset];
      if (introducer === 0x21) { // Extension
        const label = bytes[offset + 1];
        if (label === 0xFE) { // Comment Extension
          let blockOffset = offset + 2;
          let commentText = '';
          while (bytes[blockOffset] !== 0) {
            const blockSize = bytes[blockOffset];
            commentText += String.fromCharCode(...bytes.slice(blockOffset + 1, blockOffset + 1 + blockSize));
            blockOffset += 1 + blockSize;
          }
          metadata.comment = commentText;
          textStrings.push(`GIF Comment: ${commentText}`);
        }
        
        // Skip extension blocks
        let blockOffset = offset + 2;
        while (bytes[blockOffset] !== 0) {
          blockOffset += 1 + bytes[blockOffset];
        }
        offset = blockOffset + 1;
      } else if (introducer === 0x2C) { // Image Descriptor (Frame)
        frames++;
        // Check Graphic Control Extension block preceding it for delay
        let delayTime = -1;
        if (offset >= 8 && bytes[offset - 8] === 0x21 && bytes[offset - 7] === 0xF9) {
          delayTime = bytes[offset - 4] | (bytes[offset - 3] << 8);
        }
        if (delayTime === 0) {
          hiddenFrames++;
        }
        offset += 10; // header
        // Skip table-based image data
        offset++; // LZW minimum code size
        while (bytes[offset] !== 0) {
          offset += 1 + bytes[offset];
        }
        offset++; // block terminator
      } else if (introducer === 0x3B) { // Terminator
        break;
      } else {
        offset++;
      }
    }

    metadata.frames = frames;
    metadata.hiddenFrames = hiddenFrames;
    if (hiddenFrames > 0) {
      suspiciousPatterns.push(`GIF contains ${hiddenFrames} frame(s) with 0ms delay (possible hidden payload)`);
    }
  }

  // 3. LSB DECODING & ENTROPY COMPARISONS
  const pixels = imageData.data;
  const lsbBits: number[] = [];
  
  if (format === 'GIF') {
    // For GIF we ideally want palette index LSBs, but since Canvas de-indexes it to RGBA,
    // we fallback to resolved R, G, B LSBs, marking it appropriately.
    for (let i = 0; i < pixels.length; i += 4) {
      lsbBits.push(pixels[i] & 1);
      lsbBits.push(pixels[i+1] & 1);
      lsbBits.push(pixels[i+2] & 1);
    }
  } else {
    // R, G, B channels LSB
    for (let i = 0; i < pixels.length; i += 4) {
      lsbBits.push(pixels[i] & 1);
      lsbBits.push(pixels[i+1] & 1);
      lsbBits.push(pixels[i+2] & 1);
    }
  }

  // Calculate Shannon entropy on LSB bitstream (repacked into bytes)
  const lsbBytes = new Uint8Array(Math.floor(lsbBits.length / 8));
  for (let i = 0; i < lsbBytes.length; i++) {
    let byte = 0;
    for (let bit = 0; bit < 8; bit++) {
      byte |= (lsbBits[i * 8 + bit] << (7 - bit));
    }
    lsbBytes[i] = byte;
  }

  const lsbEntropy = calculateEntropy(lsbBytes);
  const wholeImageEntropy = calculateEntropy(bytes);
  const entropyGap = Math.abs(wholeImageEntropy - lsbEntropy);

  // Scan LSB stream for strings
  const lsbStrings: string[] = [];
  let currentString = '';
  for (let i = 0; i < lsbBytes.length; i++) {
    const c = lsbBytes[i];
    if (c >= 32 && c <= 126) {
      currentString += String.fromCharCode(c);
    } else {
      if (currentString.length >= 4) {
        lsbStrings.push(currentString);
      }
      currentString = '';
    }
  }
  if (currentString.length >= 4) lsbStrings.push(currentString);

  // 4. RISK ASSESSMENT WEIGHTING
  let riskScore = 10;
  
  if (format === 'PNG' || format === 'BMP') {
    // LSB entropy and gap weigh heavily
    if (lsbEntropy > 7.8) riskScore += 30;
    if (entropyGap < 1.0) riskScore += 20;
    if (lsbStrings.length > 5) riskScore += 20;
    if (suspiciousPatterns.length > 0) riskScore += 30;
  } else if (format === 'JPEG') {
    // Weight LSB/entropy down (~25%), weight trailing data and marker anomalies high (~150%)
    if (lsbEntropy > 7.8) riskScore += 10; // downweighted from 30
    if (suspiciousPatterns.some(p => p.includes('Trailing data'))) riskScore += 50; // upweighted
    if (suspiciousPatterns.some(p => p.includes('APP segment'))) riskScore += 30;
  } else if (format === 'GIF') {
    // Normalize entropy against palette size (interpreting ceiling), weight hidden frames heavily
    if (lsbEntropy > 7.2) riskScore += 25;
    if (metadata.hiddenFrames > 0) riskScore += 45;
  }

  riskScore = Math.min(100, riskScore);
  
  let riskSeverity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' = 'LOW';
  if (riskScore > 75) riskSeverity = 'CRITICAL';
  else if (riskScore > 50) riskSeverity = 'HIGH';
  else if (riskScore > 25) riskSeverity = 'MEDIUM';

  return {
    isValid,
    format,
    metadata,
    suspiciousPatterns,
    lsbEntropy,
    wholeImageEntropy,
    entropyGap,
    riskScore,
    riskSeverity,
    printableStrings: [...textStrings, ...lsbStrings.slice(0, 50)],
  };
}

function calculateEntropy(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;
  const freq = new Array<number>(256).fill(0);
  for (const b of bytes) freq[b]++;
  let entropy = 0;
  for (const count of freq) {
    if (count === 0) continue;
    const p = count / bytes.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}
