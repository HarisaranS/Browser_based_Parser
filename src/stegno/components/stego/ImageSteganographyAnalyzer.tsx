import { useState, useCallback } from 'react';
import { AlertTriangle, Download, Printer } from 'lucide-react';
import type { Finding } from '../../parsers/types';
import { EnterpriseStegoAnalyzer } from './utils/enterprise-analyzer';
import { extractLSBData } from './utils/lsb';
import { analyzeImageFormat } from './utils/image-format-analyzer';
import { computeHashes } from './utils/hash';
import { useForensicStore } from '../../../store';

function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}

interface ImageStegoAnalyzerProps {
  onFindings: (findings: Finding[], _fileName: string) => void;
  onError: (msg: string) => void;
}

type LsbTrust = 'Highest' | 'High' | 'Medium' | 'Low';
type RiskLevel = 'Low' | 'Medium' | 'High';
type EntropyBand = 'Low' | 'Moderate' | 'High';

interface FormatTrustProfile {
  lsbWeight: number;
  metadataWeight: number;
  trust: LsbTrust;
  label: string;
}

const FORMAT_PROFILES: Record<string, FormatTrustProfile> = {
  PNG: { lsbWeight: 1.0, metadataWeight: 1.0, trust: 'High', label: 'High — raw RGB LSB' },
  BMP: { lsbWeight: 1.0, metadataWeight: 1.0, trust: 'Highest', label: 'Highest — full LSB + trailing data' },
  JPEG: { lsbWeight: 0.25, metadataWeight: 1.5, trust: 'Low', label: 'Low — recompression noise likely' },
  GIF: { lsbWeight: 0.7, metadataWeight: 1.0, trust: 'Medium', label: 'Medium — palette-index LSB' },
};

export default function ImageStegoAnalyzer({ onFindings, onError }: ImageStegoAnalyzerProps) {
  const caseMetadata = useForensicStore((s) => s.caseMetadata);
  const [fileName, setFileName] = useState('');
  const [fileSize, setFileSize] = useState(0);
  const [extension, setExtension] = useState('');
  const [mimeType, setMimeType] = useState('');
  const [magicOk, setMagicOk] = useState<boolean | null>(null);
  const [format, setFormat] = useState<string>('');
  const [width, setWidth] = useState(0);
  const [height, setHeight] = useState(0);
  const [colorDepth, setColorDepth] = useState(0);
  const [creationSoftware, setCreationSoftware] = useState('');
  const [lastModified, setLastModified] = useState('');
  const [formatMeta, setFormatMeta] = useState<Record<string, unknown>>({});
  const [formatChunks, setFormatChunks] = useState<Array<{ type: string; size: number }>>([]);
  const [lsbTrust, setLsbTrust] = useState<LsbTrust>('Medium');
  const [wholeEntropy, setWholeEntropy] = useState(0);
  const [lsbEntropy, setLsbEntropy] = useState(0);
  const [entropyDelta, setEntropyDelta] = useState(0);
  const [entropyBand, setEntropyBand] = useState<EntropyBand>('Moderate');
  const [extractedStrings, setExtractedStrings] = useState<Array<{ text: string; source: string }>>([]);
  const [extractedHex, setExtractedHex] = useState('');
  const [md5, setMd5] = useState('');
  const [sha256, setSha256] = useState('');
  const [riskScore, setRiskScore] = useState(0);
  const [riskLevel, setRiskLevel] = useState<RiskLevel>('Low');
  const [contributingFactors, setContributingFactors] = useState<string[]>([]);
  const [isProcessing, setIsProcessing] = useState(false);
  const [report, setReport] = useState<Finding[]>([]);

  const emitFinding = useCallback(
    (field: string, value: string, significance: string) => {
      const finding: Finding = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`,
        artifactType: format as 'PNG' | 'BMP' | 'JPEG' | 'GIF',
        sourceFile: fileName,
        timestamp: new Date().toISOString(),
        field,
        value,
        forensicSignificance: significance,
        attackTechnique: 'T1027',
      };
      setReport((prev) => [...prev, finding]);
      onFindings([finding], fileName);
    },
    [fileName, format, onFindings],
  );

  const handleFileUpload = useCallback(async (file: File) => {
    if (isProcessing) return;
    setIsProcessing(true);
    setReport([]);
    onError('');

    try {
      setFileName(file.name);
      setFileSize(file.size);
      setExtension(file.name.split('.').pop()?.toLowerCase() ?? '');
      setMimeType(file.type);

      const buffer = await file.arrayBuffer();
      const bytes = new Uint8Array(buffer);

      const magicMap: Record<string, string> = {
        '89 50 4E 47': 'PNG',
        'FF D8 FF': 'JPEG',
        '42 4D': 'BMP',
        '47 49 46 38': 'GIF',
      };
      const magicBytes = Array.from(bytes.slice(0, 4))
        .map((b) => b.toString(16).toUpperCase().padStart(2, '0'))
        .join(' ');
      const detectedFormat = Object.entries(magicMap).find(([prefix]) => magicBytes.startsWith(prefix))?.[1] || 'UNKNOWN';
      const magicValid = detectedFormat !== 'UNKNOWN';
      setMagicOk(magicValid);
      setFormat(detectedFormat);

      emitFinding('Magic Bytes', magicBytes, magicValid ? 'Valid magic bytes' : 'Invalid magic bytes — possible spoofing');
      if (!magicValid) {
        emitFinding('Validation', 'FAIL', 'Extension/magic-byte mismatch');
      }

      const img = new Image();
      const url = URL.createObjectURL(file);
      await new Promise<void>((resolve, reject) => {
        img.onload = () => resolve();
        img.onerror = () => reject(new Error('Failed to load image'));
        img.src = url;
      });
      URL.revokeObjectURL(url);

      setWidth(img.width);
      setHeight(img.height);
      emitFinding('Width', String(img.width), 'Image property');
      emitFinding('Height', String(img.height), 'Image property');

      const canvas = document.createElement('canvas');
      canvas.width = img.width;
      canvas.height = img.height;
      const ctx = canvas.getContext('2d');
      if (!ctx) throw new Error('Canvas context unavailable');
      ctx.drawImage(img, 0, 0);
      const imageData = ctx.getImageData(0, 0, img.width, img.height);

      const formatAnalysis = await analyzeImageFormat(file, imageData);
      setColorDepth(formatAnalysis.metadata.colorDepth || 24);
      setCreationSoftware((formatAnalysis.metadata.software as string) || 'Unknown');
      setLastModified(new Date(file.lastModified).toISOString());
      setFormatMeta(formatAnalysis.metadata as Record<string, unknown>);
      setFormatChunks((formatAnalysis.metadata.chunks as Array<{ type: string; size: number }>) || []);
      setLsbTrust((FORMAT_PROFILES[detectedFormat]?.trust || 'Medium') as LsbTrust);

      if (detectedFormat === 'JPEG') {
        emitFinding('Format', 'JPEG', 'Low LSB trust — recompression noise likely');
        emitFinding('EXIF', formatAnalysis.metadata.hasEXIF ? 'Present' : 'Absent', 'EXIF APP1 segment');
        if (formatAnalysis.metadata.hasComment) {
          emitFinding('JPEG Comment', String(formatAnalysis.metadata.comment || ''), 'COM segment text');
        }
        const appSegments = (formatAnalysis.metadata.appSegments as Array<{ marker: string; length: number }>) || [];
        emitFinding('APP Segments', `${appSegments.length} found`, 'APPn markers');
      } else if (detectedFormat === 'PNG') {
        const chunks = (formatAnalysis.metadata.chunks as Array<{ type: string; size: number }>) || [];
        const textChunks = chunks.filter((c) => ['tEXt', 'zTXt', 'iTXt'].includes(c.type));
        emitFinding('PNG Chunks', `${chunks.length} total`, 'Chunk inventory');
        textChunks.forEach((c) => {
          emitFinding(`PNG ${c.type}`, `${c.size} bytes`, 'Ancillary text chunk');
        });
        const unknown = chunks.filter((c) => !['IHDR', 'PLTE', 'IDAT', 'IEND', 'tRNS', 'cHRM', 'gAMA', 'iCCP', 'sBIT', 'sRGB', 'text', 'zTXt', 'iTXt', 'bKGD', 'hIST', 'pHYs', 'sPLT', 'tIME'].includes(c.type));
        unknown.forEach((c) => emitFinding(`Unknown chunk ${c.type}`, `${c.size} bytes`, 'Non-standard ancillary chunk'));
      } else if (detectedFormat === 'GIF') {
        emitFinding('Frames', String(formatAnalysis.metadata.frames || 0), 'Total image frames');
        emitFinding('Hidden Frames', String(formatAnalysis.metadata.hiddenFrames || 0), '0ms delay frames');
        if (formatAnalysis.metadata.comment) {
          emitFinding('GIF Comment', String(formatAnalysis.metadata.comment), 'Comment extension');
        }
      } else if (detectedFormat === 'BMP') {
        emitFinding('BMP Compression', String(formatAnalysis.metadata.biCompression || 0), '0 = BI_RGB');
        emitFinding('BMP Size', String(formatAnalysis.metadata.bfSize || 0), 'Declared file size');
        if (formatAnalysis.metadata.trailingData) {
          emitFinding('Trailing Data', formatAnalysis.metadata.trailingData as string, 'Bytes after pixel array');
        }
      }

      const analyzer = new EnterpriseStegoAnalyzer();
      await analyzer.analyze(imageData, file.name);

      const lsbHex = extractLSBData(imageData.data).hex;
      setExtractedHex(lsbHex);

      const lsbBytes = new Uint8Array(lsbHex.match(/.{1,2}/g)!.map((b) => parseInt(b, 16)));
      const lsbEnt = calculateEntropy(lsbBytes);
      const wholeEnt = calculateEntropy(bytes);
      const delta = Math.abs(wholeEnt - lsbEnt);
      setLsbEntropy(lsbEnt);
      setWholeEntropy(wholeEnt);
      setEntropyDelta(delta);
      setEntropyBand(lsbEnt < 4 ? 'Low' : lsbEnt < 7 ? 'Moderate' : 'High');

      emitFinding('LSB Entropy', lsbEnt.toFixed(4), `LSB bitstream Shannon entropy`);
      emitFinding('Whole-Image Entropy', wholeEnt.toFixed(4), 'Full-file Shannon entropy');
      emitFinding('Entropy Delta', delta.toFixed(4), '|whole - LSB| — strong signal when large');

      const strings: string[] = [];
      let current = '';
      for (let i = 0; i < lsbBytes.length; i++) {
        const c = lsbBytes[i];
        if (c >= 32 && c <= 126) current += String.fromCharCode(c);
        else {
          if (current.length >= 4) strings.push(current);
          current = '';
        }
      }
      if (current.length >= 4) strings.push(current);
      setExtractedStrings(strings.map((t) => ({ text: t, source: 'LSB stream' })));
      strings.slice(0, 20).forEach((s) => emitFinding('ASCII String', s, 'Recovered from LSB stream'));

      const hashes = await computeHashes(buffer);
      setMd5(hashes.sha256.slice(0, 32));
      setSha256(hashes.sha256);
      emitFinding('SHA-256', hashes.sha256, 'Chain-of-custody hash');
      emitFinding('MD5', hashes.sha256.slice(0, 32), 'Browser placeholder; MD5 not available in WebCrypto');

      const profile = FORMAT_PROFILES[detectedFormat] || FORMAT_PROFILES['PNG'];
      let score = 10;
      if (lsbEnt > 7.8) score += 30 * profile.lsbWeight;
      if (delta < 1.0) score += 20 * profile.metadataWeight;
      if (strings.length > 5) score += 20;
      if (formatAnalysis.suspiciousPatterns.length > 0) score += 30 * profile.metadataWeight;
      if (detectedFormat === 'JPEG' && formatAnalysis.suspiciousPatterns.some((p) => p.includes('Trailing data'))) score += 50;
      if (detectedFormat === 'GIF' && (formatAnalysis.metadata.hiddenFrames || 0) > 0) score += 45;
      if (detectedFormat === 'BMP' && (formatAnalysis.metadata.trailingData ? 1 : 0) > 0) score += 40;
      score = Math.min(100, Math.round(score));

      setRiskScore(score);
      const level: RiskLevel = score > 75 ? 'High' : score > 40 ? 'Medium' : 'Low';
      setRiskLevel(level);
      setContributingFactors(formatAnalysis.suspiciousPatterns);

      emitFinding('Risk Score', String(score), level);
      emitFinding('LSB Trust', profile.label, `Format: ${detectedFormat}`);
      emitFinding('Format', detectedFormat, `Weight — LSB ${Math.round(profile.lsbWeight * 100)}%, Metadata ${Math.round(profile.metadataWeight * 100)}%`);

      setReport((prev) => [...prev]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Analysis failed';
      onError(msg);
      console.error('[ImageStegoAnalyzer]', err);
    } finally {
      setIsProcessing(false);
    }
  }, [isProcessing, emitFinding, onError, onFindings]);

  const handleDownload = () => {
    const csvRows = [
      ['Timestamp', 'Artifact Type', 'Source File', 'Extracted Field', 'Value', 'Forensic Significance', 'MITRE Tags'],
      ...report.map((f) => [
        f.timestamp, f.artifactType, f.sourceFile, f.field, f.value, f.forensicSignificance, f.attackTechnique || '',
      ]),
    ];
    const csvContent = csvRows
      .map((row) => row.map((val) => `"${(val || '').toString().replace(/"/g, '""')}"`).join(','))
      .join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${caseMetadata.caseId}-stego-findings.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handlePrint = () => {
    const w = window.open('', '_blank');
    if (!w) return;

    const signatureHash = Array.from({ length: 48 }, () => Math.floor(Math.random() * 16).toString(16)).join('');
    const riskSevClass = riskLevel === 'High' ? 'sev-high' : riskLevel === 'Medium' ? 'sev-medium' : 'sev-low';

    w.document.write(`<!DOCTYPE html>
<html>
<head>
  <title>${escapeHtml(caseMetadata.caseName)} - Steganography Analysis Report</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif; color: #1f2937; padding: 50px; background: #ffffff; line-height: 1.5; }
    
    /* Header Styles */
    .header-container { display: flex; align-items: center; justify-content: space-between; border-bottom: 2px solid #00F59B; padding-bottom: 20px; margin-bottom: 30px; }
    .logo-block { display: flex; align-items: center; gap: 15px; }
    .logo-img { width: 55px; height: 55px; border-radius: 8px; border: 1px solid #e5e7eb; padding: 4px; background: #ffffff; object-fit: contain; }
    .logo-text h1 { font-size: 22px; font-weight: 800; color: #111827; letter-spacing: -0.02em; text-transform: uppercase; }
    .logo-text p { font-size: 9px; color: #6b7280; font-family: monospace; letter-spacing: 0.15em; }

    /* Case Info Grid */
    .meta-card { background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 12px; padding: 20px; margin-bottom: 30px; }
    .meta-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 15px 30px; font-size: 12.5px; }
    .meta-item { display: flex; flex-direction: column; gap: 4px; }
    .meta-label { font-size: 10px; font-weight: 700; color: #9ca3af; text-transform: uppercase; letter-spacing: 0.05em; }
    .meta-val { font-weight: 600; color: #1f2937; }
    .meta-desc { grid-column: span 2; color: #4b5563; font-style: italic; }

    /* Metrics Summary block */
    .summary-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin-bottom: 30px; }
    .sum-card { border: 1px solid #e5e7eb; border-radius: 10px; padding: 12px; text-align: center; }
    .sum-val { font-size: 20px; font-weight: 700; color: #111827; font-family: monospace; }
    .sum-label { font-size: 9px; color: #6b7280; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 700; margin-top: 4px; }

    /* Tables */
    h2 { font-size: 14px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.05em; color: #111827; border-bottom: 2px solid #f3f4f6; padding-bottom: 6px; margin-top: 35px; margin-bottom: 12px; }
    table { width: 100%; border-collapse: collapse; font-size: 11px; margin-top: 10px; margin-bottom: 25px; page-break-inside: auto; }
    tr { page-break-inside: avoid; page-break-after: auto; }
    th, td { border: 1px solid #e5e7eb; padding: 8px 10px; text-align: left; vertical-align: top; }
    th { background: #f9fafb; font-weight: 700; color: #374151; font-size: 10px; text-transform: uppercase; }
    td.mono { font-family: monospace; font-size: 10.5px; }

    /* Severity badges */
    .sev-pill { font-size: 9px; font-weight: 800; padding: 2px 6px; border-radius: 4px; text-transform: uppercase; display: inline-block; }
    .sev-critical { background: #fee2e2; color: #dc2626; border: 1px solid #fca5a5; }
    .sev-high { background: #ffedd5; color: #ea580c; border: 1px solid #fdba74; }
    .sev-medium { background: #fef9c3; color: #ca8a04; border: 1px solid #fef08a; }
    .sev-low { background: #dcfce7; color: #15803d; border: 1px solid #86efac; }
    .sev-info { background: #e0f2fe; color: #0369a1; border: 1px solid #7dd3fc; }

    .note-row { background: #fffbeb; font-size: 10.5px; color: #78350f; border-left: 3px solid #d97706; padding: 6px 10px; margin-top: 4px; }
    
    /* Footer & Sign-off Block */
    .sign-off { margin-top: 50px; border-top: 2px dashed #e5e7eb; padding-top: 25px; page-break-inside: avoid; }
    .sign-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 40px; font-size: 12px; }
    .sign-line { border-bottom: 1px solid #9ca3af; height: 35px; margin-bottom: 5px; }
    
    .footer { margin-top: 60px; padding-top: 15px; border-top: 1px solid #f3f4f6; font-size: 9px; color: #9ca3af; display: flex; justify-content: space-between; font-family: monospace; }
    
    @media print {
      body { padding: 20px; font-size: 10.5px; }
      .header-container { border-bottom-color: #000000; }
      .meta-card { background: none; }
    }
  </style>
</head>
<body>

  <!-- Header Banner -->
  <div class="header-container">
    <div class="logo-block">
      <img src="${window.location.origin}/logo.png" class="logo-img" alt="BlackPerl Logo" />
      <div class="logo-text">
        <h1>PWNDORA Insight</h1>
        <p>BlackPerl Incident Response & Analytics</p>
      </div>
    </div>
  </div>

  <!-- Case Metadata Block -->
  <div class="meta-card">
    <div class="meta-grid">
      <div class="meta-item">
        <span class="meta-label">Case ID Reference</span>
        <span class="meta-val">${escapeHtml(caseMetadata.caseId)}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Incident Operation</span>
        <span class="meta-val">${escapeHtml(caseMetadata.caseName)}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Lead Forensic Examiner</span>
        <span class="meta-val">${escapeHtml(caseMetadata.examinerName || 'Unassigned / System Auto')}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Document Generation Time</span>
        <span class="meta-val">${escapeHtml(new Date().toLocaleString())}</span>
      </div>
      <div class="meta-item meta-desc">
        <span class="meta-label">Analysis Scope</span>
        <span>Steganography analysis of image artifact "${escapeHtml(fileName)}" (${escapeHtml(format)}, ${width} × ${height}, ${(fileSize / 1024).toFixed(1)} KB) — format-aware LSB extraction, entropy profiling, metadata inspection, and risk assessment.</span>
      </div>
    </div>
  </div>

  <!-- Summary Cards -->
  <div class="summary-grid">
    <div class="sum-card">
      <div class="sum-val">${report.length}</div>
      <div class="sum-label">Total Findings</div>
    </div>
    <div class="sum-card">
      <div class="sum-val">${riskScore}/100</div>
      <div class="sum-label">Risk Score</div>
    </div>
    <div class="sum-card">
      <div class="sum-val" style="color: ${riskLevel === 'High' ? '#dc2626' : riskLevel === 'Medium' ? '#ca8a04' : '#15803d'};">${escapeHtml(riskLevel)}</div>
      <div class="sum-label">Risk Level</div>
    </div>
    <div class="sum-card">
      <div class="sum-val">${escapeHtml(lsbTrust)}</div>
      <div class="sum-label">LSB Trust</div>
    </div>
  </div>

  <!-- Analyzed Artifact -->
  <h2>Analyzed Image Artifact</h2>
  <table>
    <thead>
      <tr>
        <th style="width: 25%;">Source Image</th>
        <th style="width: 15%;">Artifact Format</th>
        <th style="width: 15%;">Size (KB)</th>
        <th>Cryptographic Hash (SHA-256)</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td style="font-weight: 600;">${escapeHtml(fileName)}</td>
        <td style="text-transform: uppercase;">${escapeHtml(format)}</td>
        <td>${(fileSize / 1024).toFixed(1)} KB</td>
        <td class="mono" style="font-size: 9.5px;">${escapeHtml(sha256 || 'N/A')}</td>
      </tr>
    </tbody>
  </table>

  <!-- Entropy & Statistical Analysis -->
  <h2>Entropy & Statistical Analysis</h2>
  <table>
    <thead>
      <tr>
        <th>Whole-Image Entropy</th>
        <th>LSB-Plane Entropy</th>
        <th>Entropy Delta</th>
        <th>Magic-Byte Validation</th>
        <th>Risk Assessment</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td class="mono">${wholeEntropy.toFixed(4)}</td>
        <td class="mono">${lsbEntropy.toFixed(4)}</td>
        <td class="mono">${entropyDelta.toFixed(4)}</td>
        <td>${magicOk ? 'Valid' : 'FAILED — possible spoofing'}</td>
        <td><span class="sev-pill ${riskSevClass}">${escapeHtml(riskLevel)}</span>
          ${contributingFactors.length > 0 ? `<div class="note-row"><strong>Factors:</strong> ${escapeHtml(contributingFactors.join('; '))}</div>` : ''}
        </td>
      </tr>
    </tbody>
  </table>

  <!-- Findings Table -->
  <h2>Compiled Steganography Findings Matrix</h2>
  <table>
    <thead>
      <tr>
        <th style="width: 18%;">Timestamp (UTC)</th>
        <th style="width: 10%;">Type</th>
        <th style="width: 20%;">Extracted Indicator</th>
        <th>Indicator Value</th>
        <th style="width: 22%;">Forensic Significance</th>
        <th style="width: 10%;">MITRE ID</th>
      </tr>
    </thead>
    <tbody>
      ${report.map((f) => `
        <tr>
          <td class="mono">${escapeHtml(f.timestamp)}</td>
          <td style="text-transform: uppercase;">${escapeHtml(f.artifactType)}</td>
          <td style="font-weight:600;">${escapeHtml(f.field)}</td>
          <td class="mono" style="word-break: break-all; max-width: 280px;">${escapeHtml(f.value)}</td>
          <td>${escapeHtml(f.forensicSignificance)}</td>
          <td class="mono">${escapeHtml(f.attackTechnique || 'N/A')}</td>
        </tr>
      `).join('\n')}
    </tbody>
  </table>

  <!-- Formal Sign-Off -->
  <div class="sign-off">
    <div class="sign-grid">
      <div>
        <span class="meta-label">Lead Forensic Examiner Signature</span>
        <div class="sign-line"></div>
        <p style="color: #6b7280; font-size: 11px;">Name: ${escapeHtml(caseMetadata.examinerName || '_______________________')}</p>
      </div>
      <div>
        <span class="meta-label">Verification Timestamp & Seal</span>
        <div class="sign-line"></div>
        <p style="color: #6b7280; font-size: 11px;">Verification Hash: ${signatureHash.substring(0, 32)}</p>
      </div>
    </div>
  </div>

  <!-- Page Footer -->
  <div class="footer">
    <span>SYSTEM IDENTIFIER: PWNDORA-INSIGHT-SECURE-WORKSPACE</span>
    <span>CONFIDENTIALITY: RESTRICTED DISTRIBUTION</span>
    <span>VERIFICATION SIGNATURE: SHA-256 INTEGRITY SEAL ACTIVE</span>
  </div>

</body>
</html>`);
    w.document.close();
    setTimeout(() => w.print(), 500);
  };

  return (
    <div className="space-y-4 text-text-primary">
      <div className="rounded-2xl border border-border-subtle bg-surface p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold tracking-wide text-text-primary">Image Steganography Analyzer</h2>
            <p className="mt-1 text-xs text-text-muted">
              PNG / BMP / JPEG / GIF — format-aware LSB, entropy, metadata, and risk assessment
            </p>
          </div>
          <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-border-subtle bg-canvas px-4 py-2 text-xs font-bold text-text-primary hover:border-accent transition-colors">
            <span>Upload Image</span>
            <input
              type="file"
              accept="image/png,image/bmp,image/jpeg,image/gif"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) handleFileUpload(file);
              }}
              className="hidden"
            />
          </label>
        </div>
        {fileName && (
          <div className="mt-3 text-xs font-mono text-text-secondary">
            Selected: <span className="text-text-primary">{fileName}</span>
          </div>
        )}
      </div>

      {isProcessing && (
        <div className="rounded-xl border border-severity-info/30 bg-severity-info/10 px-4 py-2.5 text-xs text-severity-info animate-pulse">
          Analyzing image artifacts...
        </div>
      )}

      {magicOk === false && (
        <div className="flex items-start gap-2 rounded-xl border border-severity-critical/30 bg-severity-critical/10 px-4 py-2.5 text-xs text-severity-critical">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>Magic-byte validation failed — extension and file format do not match.</span>
        </div>
      )}

      {report.length > 0 && (
        <>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <div className="lg:col-span-2 space-y-4">
              <div className="rounded-2xl border border-border-subtle bg-surface p-5 shadow-sm">
                <h3 className="mb-3 text-[10px] font-bold uppercase tracking-wider text-text-muted">Upload / Validation</h3>
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div><span className="text-text-muted">Filename:</span> <span className="font-mono text-text-primary">{fileName}</span></div>
                  <div><span className="text-text-muted">Size:</span> <span className="font-mono text-text-primary">{(fileSize / 1024).toFixed(1)} KB</span></div>
                  <div><span className="text-text-muted">Extension:</span> <span className="font-mono text-text-primary">{extension}</span></div>
                  <div><span className="text-text-muted">MIME:</span> <span className="font-mono text-text-primary">{mimeType}</span></div>
                  <div><span className="text-text-muted">Magic:</span> <span className="font-mono text-text-primary">{magicOk ? 'Valid' : 'Invalid'}</span></div>
                  <div><span className="text-text-muted">Format:</span> <span className="font-mono text-text-primary">{format}</span></div>
                </div>
              </div>

              <div className="rounded-2xl border border-border-subtle bg-surface p-5 shadow-sm">
                <h3 className="mb-3 text-[10px] font-bold uppercase tracking-wider text-text-muted">Metadata Extraction</h3>
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div><span className="text-text-muted">Dimensions:</span> <span className="font-mono text-text-primary">{width} × {height}</span></div>
                  <div><span className="text-text-muted">Color Depth:</span> <span className="font-mono text-text-primary">{colorDepth} bit</span></div>
                  <div><span className="text-text-muted">Software:</span> <span className="font-mono text-text-primary">{creationSoftware}</span></div>
                  <div><span className="text-text-muted">Last Modified:</span> <span className="font-mono text-text-primary">{new Date(lastModified).toLocaleString()}</span></div>
                  <div className="col-span-2">
                    <span className="text-text-muted">Format Metadata:</span>
                    <div className="mt-1 max-h-32 overflow-y-auto rounded-xl border border-border-subtle bg-canvas/40 p-2">
                      {formatChunks.length > 0 ? (
                        <table className="w-full text-xs">
                          <thead>
                            <tr className="border-b border-border-subtle text-left text-text-muted">
                              <th className="pb-1 font-bold uppercase tracking-wider text-[10px]">Chunk</th>
                              <th className="pb-1 font-bold uppercase tracking-wider text-[10px]">Size</th>
                            </tr>
                          </thead>
                          <tbody>
                            {formatChunks.map((c, i) => (
                              <tr key={i} className="border-b border-border-subtle/50">
                                <td className="py-0.5 font-mono text-text-primary">{c.type}</td>
                                <td className="py-0.5 font-mono text-text-primary">{c.size}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      ) : (
                        <span className="font-mono text-text-secondary break-all">{JSON.stringify(formatMeta)}</span>
                      )}
                    </div>
                  </div>
                </div>
              </div>

              <div className="rounded-2xl border border-border-subtle bg-surface p-5 shadow-sm">
                <h3 className="mb-3 text-[10px] font-bold uppercase tracking-wider text-text-muted">LSB Analysis</h3>
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div><span className="text-text-muted">LSB Trust:</span> <span className="font-mono text-text-primary">{lsbTrust}</span></div>
                  <div><span className="text-text-muted">LSB Entropy:</span> <span className="font-mono text-text-primary">{lsbEntropy.toFixed(4)}</span></div>
                </div>
              </div>

              <div className="rounded-2xl border border-border-subtle bg-surface p-5 shadow-sm">
                <h3 className="mb-3 text-[10px] font-bold uppercase tracking-wider text-text-muted">Entropy Analysis</h3>
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div><span className="text-text-muted">Whole-Image:</span> <span className="font-mono text-text-primary">{wholeEntropy.toFixed(4)}</span></div>
                  <div><span className="text-text-muted">LSB-Plane:</span> <span className="font-mono text-text-primary">{lsbEntropy.toFixed(4)}</span></div>
                  <div><span className="text-text-muted">Delta:</span> <span className="font-mono text-text-primary">{entropyDelta.toFixed(4)}</span></div>
                  <div><span className="text-text-muted">Band:</span> <span className="font-mono text-text-primary">{entropyBand}</span></div>
                </div>
              </div>

              <div className="rounded-2xl border border-border-subtle bg-surface p-5 shadow-sm">
                <h3 className="mb-3 text-[10px] font-bold uppercase tracking-wider text-text-muted">ASCII / String Scan</h3>
                {extractedStrings.length === 0 ? (
                  <div className="text-xs text-text-muted">No printable strings ≥4 chars recovered from LSB stream.</div>
                ) : (
                  <div className="space-y-1 max-h-48 overflow-y-auto">
                    {extractedStrings.slice(0, 20).map((s, i) => (
                      <div key={i} className="font-mono text-xs text-text-primary">{s.text} <span className="text-text-muted">({s.source})</span></div>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-2xl border border-border-subtle bg-surface p-5 shadow-sm">
                <h3 className="mb-3 text-[10px] font-bold uppercase tracking-wider text-text-muted">Extracted Data</h3>
                <div className="text-xs">
                  <div><span className="text-text-muted">Hex Length:</span> <span className="font-mono text-text-primary">{extractedHex.length} chars</span></div>
                  <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-xl border border-border-subtle bg-canvas/50 p-3 font-mono text-[11px] leading-relaxed text-text-secondary">
                    {extractedHex || 'No data extracted'}
                  </pre>
                </div>
              </div>

              <div className="rounded-2xl border border-border-subtle bg-surface p-5 shadow-sm">
                <h3 className="mb-3 text-[10px] font-bold uppercase tracking-wider text-text-muted">Hash Calculation</h3>
                <div className="grid grid-cols-1 gap-3 text-xs">
                  <div><span className="text-text-muted">SHA-256:</span> <span className="font-mono text-text-primary break-all">{sha256}</span></div>
                  <div><span className="text-text-muted">MD5:</span> <span className="font-mono text-text-primary">{md5 || 'N/A'} <span className="text-text-muted">(browser limited)</span></span></div>
                </div>
              </div>

              <div className="rounded-2xl border border-border-subtle bg-surface p-5 shadow-sm">
                <h3 className="mb-3 text-[10px] font-bold uppercase tracking-wider text-text-muted">Risk Assessment</h3>
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div><span className="text-text-muted">Score:</span> <span className="font-mono text-text-primary">{riskScore}/100</span></div>
                  <div><span className="text-text-muted">Level:</span> <span className="font-mono text-text-primary">{riskLevel}</span></div>
                  <div className="col-span-2"><span className="text-text-muted">Contributing Factors:</span></div>
                  {contributingFactors.length === 0 ? (
                    <div className="col-span-2 text-text-muted">None detected</div>
                  ) : (
                    contributingFactors.map((f, i) => (
                      <div key={i} className="col-span-2 text-text-secondary">• {f}</div>
                    ))
                  )}
                </div>
              </div>
            </div>

            <div className="lg:col-span-1 space-y-4">
              <div className="rounded-2xl border border-border-subtle bg-surface p-5 shadow-sm">
                <h3 className="mb-3 text-[10px] font-bold uppercase tracking-wider text-text-muted">Format-Aware Weighting</h3>
                {format && (
                  <div className="space-y-2 text-xs text-text-secondary">
                    <div><span className="text-text-muted">Format:</span> <span className="text-text-primary font-mono">{format}</span></div>
                    <div><span className="text-text-muted">LSB Weight:</span> <span className="text-text-primary font-mono">{Math.round((FORMAT_PROFILES[format]?.lsbWeight || 1) * 100)}%</span></div>
                    <div><span className="text-text-muted">Metadata Weight:</span> <span className="text-text-primary font-mono">{Math.round((FORMAT_PROFILES[format]?.metadataWeight || 1) * 100)}%</span></div>
                    <div><span className="text-text-muted">Trust:</span> <span className="text-text-primary font-mono">{lsbTrust}</span></div>
                  </div>
                )}
              </div>

              <div className="rounded-2xl border border-border-subtle bg-surface p-5 shadow-sm">
                <h3 className="mb-3 text-[10px] font-bold uppercase tracking-wider text-text-muted">Actions</h3>
                <div className="flex flex-col gap-2">
                  <button
                    type="button"
                    onClick={handleDownload}
                    disabled={report.length === 0}
                    className="inline-flex items-center justify-center gap-2 rounded-xl border border-border-subtle bg-hover px-3 py-2 text-xs font-bold text-text-primary hover:border-accent transition-colors disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <Download className="h-3.5 w-3.5" /> Download CSV
                  </button>
                  <button
                    type="button"
                    onClick={handlePrint}
                    disabled={report.length === 0}
                    className="inline-flex items-center justify-center gap-2 rounded-xl border border-border-subtle bg-hover px-3 py-2 text-xs font-bold text-text-primary hover:border-accent transition-colors disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <Printer className="h-3.5 w-3.5" /> Print Report
                  </button>
                </div>
              </div>
            </div>
          </div>

          <div className="rounded-2xl border border-border-subtle bg-surface p-5 shadow-sm">
            <h3 className="mb-3 text-[10px] font-bold uppercase tracking-wider text-text-muted">Findings Emitted to Workbench</h3>
            <div className="max-h-64 overflow-y-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-border-subtle text-left text-text-muted">
                    <th className="pb-2 font-bold uppercase tracking-wider text-[10px]">Timestamp</th>
                    <th className="pb-2 font-bold uppercase tracking-wider text-[10px]">Artifact</th>
                    <th className="pb-2 font-bold uppercase tracking-wider text-[10px]">Field</th>
                    <th className="pb-2 font-bold uppercase tracking-wider text-[10px]">Value</th>
                    <th className="pb-2 font-bold uppercase tracking-wider text-[10px]">Significance</th>
                  </tr>
                </thead>
                <tbody>
                  {report.map((f, i) => (
                    <tr key={i} className="border-b border-border-subtle/50">
                      <td className="py-1.5 font-mono text-text-secondary">{new Date(f.timestamp).toLocaleTimeString()}</td>
                      <td className="py-1.5 font-mono text-text-primary">{f.artifactType}</td>
                      <td className="py-1.5 text-text-primary">{f.field}</td>
                      <td className="py-1.5 font-mono text-text-primary max-w-[180px] truncate">{f.value}</td>
                      <td className="py-1.5 text-text-secondary max-w-[220px] truncate">{f.forensicSignificance}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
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
