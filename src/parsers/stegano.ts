import type { ImageMetadata, LSBAnalysis, StegoIndicator, StegoAnalysis } from '../types';

const MAX_IMAGE_DIMENSION = 4096;
const ANALYSIS_SAMPLE_SIZE = 64 * 1024 * 1024;

function getEntropy(data: Uint8Array): number {
  if (data.length === 0) return 0;
  const freq = new Float64Array(256);
  for (let i = 0; i < data.length; i++) freq[data[i]]++;
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (freq[i] > 0) {
      const p = freq[i] / data.length;
      entropy -= p * Math.log2(p);
    }
  }
  return entropy;
}

function getEntropyRating(entropy: number): LSBAnalysis['entropyRating'] {
  if (entropy < 5.0) return 'low';
  if (entropy < 6.5) return 'medium';
  if (entropy < 7.5) return 'high';
  return 'very-high';
}

function chiSquaredTest(lsbPlane: Uint8Array): number {
  if (lsbPlane.length === 0) return 0;
  const observed = new Float64Array(2);
  for (let i = 0; i < lsbPlane.length; i++) observed[lsbPlane[i] & 1]++;
  const expected = lsbPlane.length / 2;
  let chi2 = 0;
  for (let i = 0; i < 2; i++) {
    const diff = observed[i] - expected;
    chi2 += (diff * diff) / expected;
  }
  return chi2;
}

function getChiSquaredVerdict(chi2: number, sampleSize: number): LSBAnalysis['chiSquaredVerdict'] {
  if (sampleSize < 1000) return 'clean';
  if (chi2 < 3.841) return 'clean';
  if (chi2 < 6.635) return 'suspicious';
  return 'likely-stego';
}

function extractJPEGExif(buffer: ArrayBuffer): Record<string, string> {
  const exif: Record<string, string> = {};
  const view = new DataView(buffer);
  if (buffer.byteLength < 4) return exif;

  const soi = view.getUint16(0, false);
  if (soi !== 0xFFD8) return exif;

  let offset = 2;
  while (offset + 4 < buffer.byteLength) {
    const marker = view.getUint16(offset, false);
    if (marker === 0xFFE1) {
      const segmentSize = view.getUint16(offset + 2, false);
      const exifHeader = new TextDecoder().decode(new Uint8Array(buffer, offset + 4, Math.min(6, segmentSize)));
      if (exifHeader.startsWith('Exif')) {
        const tiffOffset = offset + 10;
        if (tiffOffset + 8 <= buffer.byteLength) {
          const byteOrder = view.getUint16(tiffOffset, false);
          const littleEndian = byteOrder === 0x4949;
          const ifdOffset = view.getUint32(tiffOffset + 4, littleEndian);
          if (tiffOffset + ifdOffset + 2 > buffer.byteLength) break;
          const numEntries = view.getUint16(tiffOffset + ifdOffset, littleEndian);
          for (let i = 0; i < Math.min(numEntries, 100); i++) {
            const entryOffset = tiffOffset + ifdOffset + 2 + i * 12;
            if (entryOffset + 12 > buffer.byteLength) break;
            const tag = view.getUint16(entryOffset, littleEndian);
            const type = view.getUint16(entryOffset + 2, littleEndian);
            const count = view.getUint32(entryOffset + 4, littleEndian);
            const valueOffset = entryOffset + 8;

            const TAG_NAMES: Record<number, string> = {
              0x010F: 'Make', 0x0110: 'Model', 0x0112: 'Orientation',
              0x011A: 'XResolution', 0x011B: 'YResolution',
              0x0131: 'Software', 0x0132: 'DateTime',
              0x8298: 'Copyright', 0x8769: 'ExifIFD',
              0xA005: 'InteropIFD', 0xA430: 'CameraOwnerName',
              0xA431: 'BodySerialNumber', 0xA432: 'LensInfo',
              0xA433: 'LensMake', 0xA434: 'LensModel',
            };

            const name = TAG_NAMES[tag] || `Tag0x${tag.toString(16).toUpperCase()}`;

            if (type === 2 && count <= 200) {
              const strOffset = count <= 4
                ? valueOffset
                : tiffOffset + view.getUint32(valueOffset, littleEndian);
              if (strOffset + count <= buffer.byteLength) {
                const bytes = new Uint8Array(buffer, strOffset, count);
                exif[name] = new TextDecoder().decode(bytes).replace(/\0/g, '');
              }
            } else if (type === 3 && count === 1) {
              exif[name] = view.getUint16(valueOffset, littleEndian).toString();
            } else if (type === 4 && count === 1) {
              exif[name] = view.getUint32(valueOffset, littleEndian).toString();
            }
          }
        }
      }
      break;
    }
    if (marker === 0xFFDA) break;
    const segSize = view.getUint16(offset + 2, false);
    offset += 2 + segSize;
  }
  return exif;
}

function extractPNGMetadata(buffer: ArrayBuffer): { metadata: Partial<ImageMetadata>; textChunks: string[] } {
  const view = new DataView(buffer);
  const textChunks: string[] = [];
  const metadata: Partial<ImageMetadata> = {};

  if (buffer.byteLength < 8) return { metadata, textChunks };
  const sig = new TextDecoder().decode(new Uint8Array(buffer, 0, 8));
  if (sig !== '\x89PNG\r\n\x1a\n') return { metadata, textChunks };

  let offset = 8;
  while (offset + 8 < buffer.byteLength) {
    const chunkLen = view.getUint32(offset, false);
    if (offset + 12 + chunkLen > buffer.byteLength) break;
    const chunkType = new TextDecoder().decode(new Uint8Array(buffer, offset + 4, 4));
    offset += 8;

    if (chunkType === 'IHDR' && offset + 13 <= buffer.byteLength) {
      metadata.width = view.getUint32(offset, false);
      metadata.height = view.getUint32(offset + 4, false);
      metadata.colorDepth = view.getUint8(offset + 8);
      metadata.hasAlpha = view.getUint8(offset + 10) === 6 || view.getUint8(offset + 10) === 4;
    }

    if ((chunkType === 'tEXt' || chunkType === 'iTXt' || chunkType === 'zTXt') && chunkLen > 0) {
      const chunkData = new Uint8Array(buffer, offset, Math.min(chunkLen, 1024));
      const text = new TextDecoder().decode(chunkData).replace(/\0/g, ': ');
      textChunks.push(text.substring(0, 200));
    }

    offset += chunkLen + 4;
  }
  return { metadata, textChunks };
}

function detectAppendedData(buffer: ArrayBuffer, format: string): number {
  const view = new DataView(buffer);
  if (format === 'image/jpeg') {
    for (let i = buffer.byteLength - 2; i >= Math.max(0, buffer.byteLength - 1024); i--) {
      if (view.getUint16(i, false) === 0xFFD9) return buffer.byteLength - i - 2;
    }
    return 0;
  }
  if (format === 'image/png') {
    const iend = new TextDecoder().decode(new Uint8Array(buffer, buffer.byteLength - 12, 4));
    if (iend === 'IEND') return 0;
    for (let i = buffer.byteLength - 12; i >= Math.max(0, buffer.byteLength - 1024); i--) {
      const chunk = new TextDecoder().decode(new Uint8Array(buffer, i, 4));
      if (chunk === 'IEND') return buffer.byteLength - (i + 8);
    }
    return 0;
  }
  return 0;
}

function analyzeLSBFromPixelData(
  imageData: ImageData,
  maxPixels: number
): LSBAnalysis[] {
  const pixels = imageData.data;
  const totalPixels = Math.min(imageData.width * imageData.height, maxPixels);
  const channels = [
    { name: 'Red (R)', offset: 0 },
    { name: 'Green (G)', offset: 1 },
    { name: 'Blue (B)', offset: 2 },
    { name: 'Alpha (A)', offset: 3 },
  ];

  return channels.map(ch => {
    const lsbPlane = new Uint8Array(totalPixels);
    const channelValues = new Uint8Array(totalPixels);

    for (let i = 0; i < totalPixels; i++) {
      channelValues[i] = pixels[i * 4 + ch.offset];
      lsbPlane[i] = pixels[i * 4 + ch.offset] & 1;
    }

    const entropy = getEntropy(channelValues);
    const lsbEntropy = getEntropy(lsbPlane);
    const chi2 = chiSquaredTest(lsbPlane);
    const zeroCount = lsbPlane.filter(v => v === 0).length;
    const oneCount = totalPixels - zeroCount;
    const lsbFrequencyRatio = oneCount / totalPixels;

    return {
      channelName: ch.name,
      entropy,
      entropyRating: getEntropyRating(entropy),
      zeroCount,
      oneCount,
      totalBits: totalPixels,
      chiSquared: chi2,
      chiSquaredVerdict: getChiSquaredVerdict(chi2, totalPixels),
      lsbFrequencyRatio,
    };
  });
}

function generateIndicators(
  lsbAnalysis: LSBAnalysis[],
  metadata: ImageMetadata,
  appendedDataSize: number,
  exif: Record<string, string>
): StegoIndicator[] {
  const indicators: StegoIndicator[] = [];

  const suspiciousChannels = lsbAnalysis.filter(a => a.chiSquaredVerdict === 'likely-stego');
  indicators.push({
    name: 'Chi-Squared LSB Analysis',
    severity: suspiciousChannels.length >= 2 ? 'critical' : suspiciousChannels.length === 1 ? 'high' : 'info',
    description: suspiciousChannels.length > 0
      ? `${suspiciousChannels.length} channel(s) flagged: ${suspiciousChannels.map(c => c.channelName).join(', ')}. Statistical distribution suggests non-random LSB data.`
      : 'LSB distribution appears natural across all channels.',
    detected: suspiciousChannels.length > 0,
  });

  const highEntropyChannels = lsbAnalysis.filter(a => a.entropyRating === 'very-high');
  indicators.push({
    name: 'LSB Entropy Anomaly',
    severity: highEntropyChannels.length >= 2 ? 'high' : 'medium',
    description: highEntropyChannels.length > 0
      ? `${highEntropyChannels.length} channel(s) with very high entropy (>7.5): ${highEntropyChannels.map(c => `${c.channelName} (${c.entropy.toFixed(2)})`).join(', ')}. Encrypted/compressed data embedded in LSB has near-maximum entropy.`
      : 'LSB entropy is within normal range.',
    detected: highEntropyChannels.length > 0,
  });

  const unbalancedChannels = lsbAnalysis.filter(a => a.lsbFrequencyRatio > 0.55 || a.lsbFrequencyRatio < 0.45);
  indicators.push({
    name: 'LSB Frequency Imbalance',
    severity: 'medium',
    description: unbalancedChannels.length > 0
      ? `${unbalancedChannels.length} channel(s) show LSB bit imbalance: ${unbalancedChannels.map(c => `${c.channelName} (${(c.lsbFrequencyRatio * 100).toFixed(1)}% ones)`).join(', ')}. Natural images typically have ~50% ratio.`
      : 'LSB frequency ratio is balanced (~50%).',
    detected: unbalancedChannels.length > 0,
  });

  indicators.push({
    name: 'Appended Data After Image End',
    severity: appendedDataSize > 1024 ? 'high' : appendedDataSize > 0 ? 'medium' : 'info',
    description: appendedDataSize > 0
      ? `${appendedDataSize} bytes of data found after image end marker. This is a common steganography technique — appending payload after the legitimate image termination.`
      : 'No appended data detected after image end marker.',
    detected: appendedDataSize > 0,
  });

  const suspiciousExif = Object.keys(exif).filter(k =>
    k.includes('Comment') || k.includes('UserComment') || k.includes('ImageDescription') || k.includes('XPAuthor')
  );
  indicators.push({
    name: 'EXIF Metadata Anomalies',
    severity: suspiciousExif.length > 0 ? 'medium' : 'info',
    description: suspiciousExif.length > 0
      ? `Suspicious EXIF fields present: ${suspiciousExif.join(', ')}. These fields can be abused to hide small payloads.`
      : 'No suspicious EXIF fields detected.',
    detected: suspiciousExif.length > 0,
  });

  indicators.push({
    name: 'Image Format Assessment',
    severity: 'info',
    description: metadata.format === 'image/png'
      ? 'PNG format supports lossless editing — LSB steganography preserves data integrity. Higher stego risk than JPEG.'
      : metadata.format === 'image/jpeg'
        ? 'JPEG format uses lossy compression — LSB steganography must survive recompression. Lower stego risk than PNG, but still possible.'
        : 'BMP format has no compression — LSB steganography is trivial to implement.',
    detected: false,
  });

  const hasSuspiciousExifSoftware = Boolean(exif.Software && (
    exif.Software.toLowerCase().includes('steg') ||
    exif.Software.toLowerCase().includes('hide') ||
    exif.Software.toLowerCase().includes('secret')
  ));
  indicators.push({
    name: 'Suspicious Software Tag',
    severity: hasSuspiciousExifSoftware ? 'high' : 'info',
    description: hasSuspiciousExifSoftware
      ? `EXIF Software field contains suspicious keyword: "${exif.Software}". This may indicate steganography tool usage.`
      : 'No suspicious keywords in EXIF Software field.',
    detected: hasSuspiciousExifSoftware,
  });

  return indicators;
}

function getOverallRisk(indicators: StegoIndicator[], lsbAnalysis: LSBAnalysis[]): StegoAnalysis['overallRisk'] {
  const criticalCount = indicators.filter(i => i.severity === 'critical' && i.detected).length;
  const highCount = indicators.filter(i => i.severity === 'high' && i.detected).length;
  const likelyStegoChannels = lsbAnalysis.filter(a => a.chiSquaredVerdict === 'likely-stego').length;

  if (criticalCount >= 2 || likelyStegoChannels >= 3) return 'critical';
  if (criticalCount >= 1 || highCount >= 2) return 'high';
  if (highCount >= 1) return 'medium';
  if (indicators.some(i => i.severity === 'medium' && i.detected)) return 'low';
  return 'clean';
}

function buildSummary(
  risk: StegoAnalysis['overallRisk'],
  indicators: StegoIndicator[],
  lsbAnalysis: LSBAnalysis[],
  metadata: ImageMetadata,
  appendedDataSize: number
): string {
  const parts: string[] = [];
  parts.push(`${metadata.width}x${metadata.height} ${metadata.format.split('/')[1].toUpperCase()} image (${(metadata.fileSize / 1024).toFixed(1)} KB).`);

  if (risk === 'clean') {
    parts.push('No steganographic indicators detected. Image appears clean.');
  } else if (risk === 'critical') {
    parts.push('CRITICAL: Multiple strong steganographic indicators detected. High confidence that hidden data is present.');
  } else if (risk === 'high') {
    parts.push('HIGH RISK: Strong steganographic indicators detected. Hidden data likely present.');
  } else if (risk === 'medium') {
    parts.push('MEDIUM RISK: Some suspicious indicators found. Further analysis recommended.');
  } else {
    parts.push('LOW RISK: Minor anomalies detected but may be benign.');
  }

  const flagged = lsbAnalysis.filter(a => a.chiSquaredVerdict !== 'clean');
  if (flagged.length > 0) parts.push(`Chi-squared flagged: ${flagged.map(a => a.channelName).join(', ')}.`);
  if (appendedDataSize > 0) parts.push(`${appendedDataSize} bytes appended after image end.`);

  return parts.join(' ');
}

export async function analyzeImage(
  buffer: ArrayBuffer,
  fileName: string
): Promise<StegoAnalysis> {
  const view = new DataView(buffer);
  const uint8 = new Uint8Array(buffer);

  let format = 'image/png';
  let metadata: ImageMetadata = {
    width: 0, height: 0, colorDepth: 8, hasAlpha: false,
    format: 'image/png', mimeType: 'image/png', fileSize: buffer.byteLength,
    exif: {}, iccProfile: false, comments: [], xmpData: null,
  };

  if (buffer.byteLength < 8) throw new Error('File too small to be a valid image');

  const sig32 = view.getUint32(0, false);
  const sig16 = view.getUint16(0, false);

  if (sig16 === 0xFFD8) {
    format = 'image/jpeg';
    metadata.format = 'image/jpeg';
    metadata.mimeType = 'image/jpeg';
    metadata.exif = extractJPEGExif(buffer);
  } else if (sig32 === 0x89504E47) {
    format = 'image/png';
    const { metadata: pngMeta, textChunks } = extractPNGMetadata(buffer);
    Object.assign(metadata, pngMeta);
    metadata.format = 'image/png';
    metadata.mimeType = 'image/png';
    metadata.comments = textChunks;
  } else if (sig32 === 0x424D5020 || sig32 === 0x424D0000 || (uint8[0] === 0x42 && uint8[1] === 0x4D)) {
    format = 'image/bmp';
    metadata.format = 'image/bmp';
    metadata.mimeType = 'image/bmp';
    if (buffer.byteLength >= 26) {
      metadata.width = view.getInt32(18, true);
      metadata.height = Math.abs(view.getInt32(22, true));
      metadata.colorDepth = view.getUint16(28, true);
    }
  } else {
    throw new Error('Unsupported image format. Only PNG, JPEG, and BMP are supported.');
  }

  const appendedDataSize = detectAppendedData(buffer, format);

  if (metadata.width === 0 || metadata.height === 0 || metadata.width > 65536 || metadata.height > 65536) {
    throw new Error('Invalid image dimensions');
  }

  const blob = new Blob([buffer.slice(0, Math.min(buffer.byteLength, ANALYSIS_SAMPLE_SIZE))], { type: metadata.mimeType });
  const bitmap = await createImageBitmap(blob);

  const w = Math.min(bitmap.width, MAX_IMAGE_DIMENSION);
  const h = Math.min(bitmap.height, MAX_IMAGE_DIMENSION);

  const canvas = new OffscreenCanvas(w, h);
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('Could not create canvas context');

  const bitmapWidth = bitmap.width;
  const bitmapHeight = bitmap.height;

  ctx.drawImage(bitmap, 0, 0, w, h);
  bitmap.close();

  const imageData = ctx.getImageData(0, 0, w, h);
  const maxPixels = Math.min(w * h, 1000000);

  metadata.width = bitmapWidth;
  metadata.height = bitmapHeight;

  const lsbAnalysis = analyzeLSBFromPixelData(imageData, maxPixels);
  const indicators = generateIndicators(lsbAnalysis, metadata, appendedDataSize, metadata.exif);
  const overallRisk = getOverallRisk(indicators, lsbAnalysis);
  const overallConfidence = indicators.filter(i => i.detected).length / indicators.length;

  return {
    metadata,
    lsbAnalysis,
    indicators,
    overallRisk,
    overallConfidence: Math.min(overallConfidence + 0.3, 0.99),
    summary: buildSummary(overallRisk, indicators, lsbAnalysis, metadata, appendedDataSize),
    appendedDataSize,
    suspiciousEntropyChannels: lsbAnalysis.filter(a => a.entropyRating === 'very-high').length,
  };
}

export function generateImageFindings(analysis: StegoAnalysis, fileName: string) {
  const findings: Array<{
    extractedField: string;
    value: string;
    forensicSignificance: string;
    severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
    raw?: string;
  }> = [];

  const { metadata, lsbAnalysis, indicators, overallRisk } = analysis;

  findings.push({
    extractedField: 'Image Metadata',
    value: `${metadata.width}x${metadata.height} ${metadata.format.split('/')[1].toUpperCase()} | ${metadata.colorDepth}-bit | ${(metadata.fileSize / 1024).toFixed(1)} KB`,
    forensicSignificance: `Image dimensions and format determine steganographic capacity. A ${metadata.width}x${metadata.height} image has ${(metadata.width * metadata.height * 3).toLocaleString()} LSB bits available for data embedding.`,
    severity: 'info',
  });

  for (const lsb of lsbAnalysis) {
    const isFlagged = lsb.chiSquaredVerdict !== 'clean' || lsb.entropyRating === 'very-high';
    findings.push({
      extractedField: `LSB Analysis — ${lsb.channelName}`,
      value: `Entropy: ${lsb.entropy.toFixed(3)} (${lsb.entropyRating}) | χ²: ${lsb.chiSquared.toFixed(2)} (${lsb.chiSquaredVerdict}) | LSB ratio: ${(lsb.lsbFrequencyRatio * 100).toFixed(1)}%`,
      forensicSignificance: isFlagged
        ? `${lsb.channelName} shows anomalous LSB distribution. χ²=${lsb.chiSquared.toFixed(2)} (threshold=6.635). ${lsb.chiSquaredVerdict === 'likely-stego' ? 'High confidence of embedded data.' : 'Moderate anomaly — requires further analysis.'}`
        : `${lsb.channelName} LSB distribution appears natural. No steganographic indicators.`,
      severity: isFlagged ? (lsb.chiSquaredVerdict === 'likely-stego' ? 'critical' : 'high') : 'info',
    });
  }

  for (const indicator of indicators) {
    if (indicator.detected && indicator.severity !== 'info') {
      findings.push({
        extractedField: `Stego Indicator — ${indicator.name}`,
        value: indicator.description,
        forensicSignificance: `Indicator "${indicator.name}" was triggered. ${indicator.description}`,
        severity: indicator.severity,
      });
    }
  }

  if (analysis.appendedDataSize > 0) {
    findings.push({
      extractedField: 'Appended Data Detected',
      value: `${analysis.appendedDataSize} bytes found after image end marker`,
      forensicSignificance: `Data appended after the image termination marker is a common steganography technique. The ${analysis.appendedDataSize} extra bytes may contain a hidden payload.`,
      severity: analysis.appendedDataSize > 1024 ? 'high' : 'medium',
    });
  }

  const exifEntries = Object.entries(metadata.exif);
  if (exifEntries.length > 0) {
    findings.push({
      extractedField: 'EXIF Metadata',
      value: exifEntries.map(([k, v]) => `${k}: ${v}`).join(' | '),
      forensicSignificance: 'EXIF metadata can contain hidden data in comment fields, author tags, or custom tags. Review all fields for suspicious content.',
      severity: 'info',
    });
  }

  findings.push({
    extractedField: 'Overall Risk Assessment',
    value: `${overallRisk.toUpperCase()} risk | ${(analysis.overallConfidence * 100).toFixed(0)}% confidence`,
    forensicSignificance: analysis.summary,
    severity: overallRisk === 'critical' ? 'critical' : overallRisk === 'high' ? 'high' : overallRisk === 'medium' ? 'medium' : 'low',
  });

  return findings;
}
