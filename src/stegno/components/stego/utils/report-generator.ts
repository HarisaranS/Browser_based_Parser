import type { StegoReport } from '../type-defs';
import JSZip from 'jszip';

export class ReportGenerator {
  static generateReport(data: StegoReport): string {
    const dims = data.dimensions ?? { width: 0, height: 0, aspectRatio: 0 };
    const totalPixels = data.totalPixels ?? 0;
    const analysis = data.analysis;
    const severity = analysis?.riskAssessment.severity ?? 'LOW';
    const confidence = analysis?.riskAssessment.confidenceScore ?? 0;
    const date = new Date().toLocaleString();
    
    let report = `╔══════════════════════════════════════════════════════════════════════════════╗
║                         STEGANOGRAPHY ANALYSIS REPORT                           ║
╠══════════════════════════════════════════════════════════════════════════════╣`;

    report += `
║  File Information:                                                            ║
║    • File Name: ${data.fileName.padEnd(56)}║
    ║    • File Size: ${(data.fileSize / 1024).toFixed(2)} KB (${(data.fileSize / 1024 / 1024).toFixed(2)} MB)      ║
    ║    • Format: ${data.fileCategory.padEnd(56)}║
    ║    • Dimensions: ${dims.width} × ${dims.height} (${dims.aspectRatio.toFixed(2)}:1)          ║
    ║    • Total Pixels: ${totalPixels.toLocaleString()}                                              ║
    ║    • File Type: ${data.fileType.padEnd(56)}║
║    • Analysis Date: ${date.padEnd(56)}║`;

    report += `
║  Risk Assessment:                                                             ║
║    • Severity: [${this.getSeverityBar(severity)}]${this.padRight(severity.toUpperCase(), 51)}║
    ║    • Confidence: ${confidence.toString().padEnd(6)}%                                            ║`;

    if (analysis) {
      report += this.generateStatisticalSection(data);
      report += this.generateRiskIndicatorsSection(data);
    }

    report += this.generateExtractedDataSection(data);
    report += this.generateSignatureSection(data);

    if (analysis) {
      report += `
║  Risk Factors Breakdown:                                                       ║
║    • Chi-Square Analysis: ${this.formatPercent(analysis.statistical.chiSquare > 1000 ? 25 : 0)}%                     ║
║    • Entropy Deviation: ${this.formatPercent(analysis.statistical.entropy < 6.5 || analysis.statistical.entropy > 7.8 ? 20 : 0)}%         ║
║    • Data Hiding Index: ${this.formatPercent(analysis.statistical.dataHidingIndex > 20 ? 20 : 0)}%                           ║
║    • Bit Plane Distribution: ${this.formatPercent(Math.abs(analysis.statistical.bitPlaneDistribution.bit0 - 50) > 5 ? 15 : 0)}%           ║
║    • Visual Artifacts: ${this.formatPercent(analysis.visual.pixelDiffRate > 15 ? 15 : 0)}%                                  ║
║    • Structural Similarity: ${this.formatPercent(analysis.visual.structuralSimilarity < 70 ? 5 : 0)}%                             ║`;
    }

    report += `
╚══════════════════════════════════════════════════════════════════════════════╝`;
    
    return report;
  }

  static async generateJSONExport(data: StegoReport): Promise<Blob> {
    return new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  }

  static async generateCSVExport(data: StegoReport): Promise<Blob> {
    const analysis = data.analysis;
    const dims = data.dimensions ?? { width: 0, height: 0 };
    const rows = [
      ['Analysis Type', 'Value', 'Description'],
      ['File Name', data.fileName, ''],
      ['File Size', `${(data.fileSize / 1024).toFixed(2)} KB (${(data.fileSize / 1024 / 1024).toFixed(2)} MB)`, ''],
      ['Format', data.fileCategory, ''],
      ['Dimensions', `${dims.width} × ${dims.height}`, ''],
      ['Total Pixels', data.totalPixels?.toString() ?? '0', ''],
    ];

    if (analysis) {
      rows.push(['Risk Severity', analysis.riskAssessment.severity, this.getRiskDescription(analysis.riskAssessment.severity)]);
      rows.push(['Confidence Score', `${analysis.riskAssessment.confidenceScore}%`, '']);
      rows.push(['Chi-Square', analysis.statistical.chiSquare.toFixed(2), 'Higher values indicate potential steganography']);
      rows.push(['Entropy', analysis.statistical.entropy.toFixed(4), 'Expected: 6.5-7.8 for natural images']);
      rows.push(['Noise Level', analysis.statistical.noiseLevel.toFixed(4), 'Average pixel difference']);
      rows.push(['Data Hiding Index', `${analysis.statistical.dataHidingIndex.toFixed(2)}%`, 'Percentage of modified bits']);
      rows.push(['Bit 0 Distribution', `${((analysis.statistical.bitPlaneDistribution.bit0 / 2) * 100).toFixed(1)}%`, '']);
      rows.push(['Bit 1 Distribution', `${((analysis.statistical.bitPlaneDistribution.bit1 / 2) * 100).toFixed(1)}%`, '']);
      rows.push(['Bit 2 Distribution', `${((analysis.statistical.bitPlaneDistribution.bit2 / 2) * 100).toFixed(1)}%`, '']);
      rows.push(['Bit 3 Distribution', `${((analysis.statistical.bitPlaneDistribution.bit3 / 2) * 100).toFixed(1)}%`, '']);
      rows.push(['Bit 4 Distribution', `${((analysis.statistical.bitPlaneDistribution.bit4 / 2) * 100).toFixed(1)}%`, '']);
      rows.push(['Bit 5 Distribution', `${((analysis.statistical.bitPlaneDistribution.bit5 / 2) * 100).toFixed(1)}%`, '']);
      rows.push(['Bit 6 Distribution', `${((analysis.statistical.bitPlaneDistribution.bit6 / 2) * 100).toFixed(1)}%`, '']);
      rows.push(['Bit 7 Distribution', `${((analysis.statistical.bitPlaneDistribution.bit7 / 2) * 100).toFixed(1)}%`, '']);
      rows.push(['Pixel Difference Rate', `${analysis.visual.pixelDiffRate.toFixed(2)}%`, 'Percentage of high variation pixels']);
      rows.push(['Structural Similarity', `${analysis.visual.structuralSimilarity.toFixed(2)}%`, 'Image structural integrity']);
      rows.push(['Color Difference', analysis.visual.colorDifference.toFixed(4), 'Average color variation']);
      rows.push(['Edge Detection - Horizontal', analysis.visual.edgeDetection.horizontal.toFixed(4), '']);
      rows.push(['Edge Detection - Vertical', analysis.visual.edgeDetection.vertical.toFixed(4), '']);
      rows.push(['Edge Detection - Diagonal', analysis.visual.edgeDetection.diagonal.toFixed(4), '']);
      rows.push(['High Noise Areas', analysis.visual.artifactRegions.highNoiseAreas.toString(), 'pixels']);
      rows.push(['Consistent Regions', analysis.visual.artifactRegions.consistentRegions.toString(), 'pixels']);
      rows.push(['Suspicious Regions', analysis.visual.artifactRegions.suspiciousRegions.toString(), 'pixels']);
      rows.push(['Low Frequency Energy', `${(analysis.dct.frequencyEnergy.low * 100).toFixed(1)}%`, '']);
      rows.push(['Mid Frequency Energy', `${(analysis.dct.frequencyEnergy.mid * 100).toFixed(1)}%`, '']);
      rows.push(['High Frequency Energy', `${(analysis.dct.frequencyEnergy.high * 100).toFixed(1)}%`, '']);
      rows.push(['Spectral Irregularities', analysis.dct.spectralIrregularities.length ? (analysis.dct.spectralIrregularities.reduce((a, b) => a + b, 0) / analysis.dct.spectralIrregularities.length).toFixed(2) : 'N/A', '']);
      rows.push(['Compression Artifacts', `${(analysis.dct.compressionArtifacts * 100).toFixed(2)}%`, '']);
    }

    const csv = rows
      .map(row => row.map(cell => `"${String(cell).replace(/"/g, '""')}"`).join(','))
      .join('\n');

    return new Blob([csv], { type: 'text/csv' });
  }

  static async generateHTMLOutput(data: StegoReport): Promise<string> {
    const analysis = data.analysis;
    const dims = data.dimensions ?? { width: 0, height: 0 };
    const totalPixels = data.totalPixels ?? 0;
    const date = new Date().toLocaleString();
    const severity = analysis?.riskAssessment.severity ?? 'LOW';
    const confidence = analysis?.riskAssessment.confidenceScore ?? 0;
    const riskColor = this.getRiskColor(severity);
    
    if (!analysis) {
      return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Steganography Analysis Report</title>
    <style>
        body { font-family: 'Courier New', monospace; background-color: #0a0a0a; color: #e0e0e0; padding: 20px; }
        .header { background-color: #1a1a1a; padding: 20px; border-radius: 8px; margin-bottom: 20px; }
        .section { background-color: #1a1a1a; padding: 20px; border-radius: 8px; margin-bottom: 20px; }
        .section-title { color: ${riskColor}; font-weight: bold; margin-bottom: 15px; }
        .metric { display: flex; justify-content: space-between; padding: 8px 0; border-bottom: 1px solid #333; }
        .metric-label { color: #888; }
        .metric-value { font-weight: bold; }
    </style>
</head>
<body>
    <div class="header">
        <h1>Steganography Analysis Report</h1>
        <p>Generated: ${date}</p>
    </div>
    <div class="section">
        <div class="section-title">File Information</div>
        <div class="metric"><span class="metric-label">File Name</span><span class="metric-value">${data.fileName}</span></div>
        <div class="metric"><span class="metric-label">File Size</span><span class="metric-value">${(data.fileSize / 1024).toFixed(2)} KB</span></div>
        <div class="metric"><span class="metric-label">Format</span><span class="metric-value">${data.fileCategory}</span></div>
        <div class="metric"><span class="metric-label">Dimensions</span><span class="metric-value">${dims.width} × ${dims.height}</span></div>
        <div class="metric"><span class="metric-label">Total Pixels</span><span class="metric-value">${totalPixels.toLocaleString()}</span></div>
    </div>
    <div class="section">
        <div class="section-title">Analysis</div>
        <div style="color: #888;">No image analysis data available for this file type.</div>
    </div>
</body>
</html>`;
    }
    
    return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Steganography Analysis Report</title>
    <style>
        body { font-family: 'Courier New', monospace; background-color: #0a0a0a; color: #e0e0e0; padding: 20px; }
        .header { background-color: #1a1a1a; padding: 20px; border-radius: 8px; margin-bottom: 20px; }
        .section { background-color: #1a1a1a; padding: 20px; border-radius: 8px; margin-bottom: 20px; }
        .section-title { color: ${riskColor}; font-weight: bold; margin-bottom: 15px; }
        .metric { display: flex; justify-content: space-between; padding: 8px 0; border-bottom: 1px solid #333; }
        .metric-label { color: #888; }
        .metric-value { font-weight: bold; }
        .risk-bar { height: 20px; background-color: #333; border-radius: 4px; overflow: hidden; margin-top: 5px; }
        .risk-fill { height: 100%; background-color: ${riskColor}; }
        table { width: 100%; border-collapse: collapse; }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #333; }
        th { background-color: #1a1a1a; color: #888; }
    </style>
</head>
<body>
    <div class="header">
        <h1>Steganography Analysis Report</h1>
        <p>Generated: ${date}</p>
    </div>
    
    <div class="section">
        <div class="section-title">File Information</div>
        <div class="metric"><span class="metric-label">File Name</span><span class="metric-value">${data.fileName}</span></div>
        <div class="metric"><span class="metric-label">File Size</span><span class="metric-value">${(data.fileSize / 1024).toFixed(2)} KB</span></div>
        <div class="metric"><span class="metric-label">Format</span><span class="metric-value">${data.fileCategory}</span></div>
        <div class="metric"><span class="metric-label">Dimensions</span><span class="metric-value">${dims.width} × ${dims.height}</span></div>
        <div class="metric"><span class="metric-label">Total Pixels</span><span class="metric-value">${totalPixels.toLocaleString()}</span></div>
    </div>
    
    <div class="section">
        <div class="section-title">Risk Assessment</div>
        <div class="metric"><span class="metric-label">Severity</span><span class="metric-value" style="color: ${riskColor}">${severity}</span></div>
        <div class="metric"><span class="metric-label">Confidence</span><span class="metric-value">${confidence}%</span></div>
        <div class="risk-bar">
            <div class="risk-fill" style="width: ${confidence}%"></div>
        </div>
    </div>
    
    <div class="section">
        <div class="section-title">Statistical Analysis</div>
        <div class="metric"><span class="metric-label">Chi-Square</span><span class="metric-value">${analysis.statistical.chiSquare.toFixed(2)}</span></div>
        <div class="metric"><span class="metric-label">Entropy</span><span class="metric-value">${analysis.statistical.entropy.toFixed(4)}</span></div>
        <div class="metric"><span class="metric-label">Noise Level</span><span class="metric-value">${analysis.statistical.noiseLevel.toFixed(4)}</span></div>
        <div class="metric"><span class="metric-label">Data Hiding Index</span><span class="metric-value">${analysis.statistical.dataHidingIndex.toFixed(2)}%</span></div>
    </div>
    
    <div class="section">
        <div class="section-title">Visual Analysis</div>
        <div class="metric"><span class="metric-label">Pixel Difference Rate</span><span class="metric-value">${analysis.visual.pixelDiffRate.toFixed(2)}%</span></div>
        <div class="metric"><span class="metric-label">Structural Similarity</span><span class="metric-value">${analysis.visual.structuralSimilarity.toFixed(2)}%</span></div>
        <div class="metric"><span class="metric-label">Color Difference</span><span class="metric-value">${analysis.visual.colorDifference.toFixed(4)}</span></div>
        <div class="metric"><span class="metric-label">High Noise Areas</span><span class="metric-value">${analysis.visual.artifactRegions.highNoiseAreas}</span></div>
    </div>
    
    <div class="section">
        <div class="section-title">DCT Analysis</div>
        <div class="metric"><span class="metric-label">Low Frequency Energy</span><span class="metric-value">${(analysis.dct.frequencyEnergy.low * 100).toFixed(1)}%</span></div>
        <div class="metric"><span class="metric-label">Mid Frequency Energy</span><span class="metric-value">${(analysis.dct.frequencyEnergy.mid * 100).toFixed(1)}%</span></div>
        <div class="metric"><span class="metric-label">High Frequency Energy</span><span class="metric-value">${(analysis.dct.frequencyEnergy.high * 100).toFixed(1)}%</span></div>
        <div class="metric"><span class="metric-label">Spectral Irregularities</span><span class="metric-value">${(analysis.dct.spectralIrregularities.reduce((a, b) => a + b, 0) / analysis.dct.spectralIrregularities.length).toFixed(2)}</span></div>
    </div>
    
    <div class="section">
        <div class="section-title">Detected Signatures</div>
        ${data.signatureDetection.signatures.map((sig: any) => `
            <div style="padding: 8px 0; border-bottom: 1px solid #333;">
                <strong>${sig.type}</strong>: ${sig.description} (Offset: ${sig.offset})
            </div>
        `).join('') || '<div style="color: #888;">No signatures detected</div>'}
    </div>
    
    <div class="section">
        <div class="section-title">Risk Factors Breakdown</div>
        <div class="metric"><span class="metric-label">Chi-Square Analysis</span><span class="metric-value">${this.formatPercent(analysis.statistical.chiSquare > 1000 ? 25 : 0)}%</span></div>
        <div class="metric"><span class="metric-label">Entropy Deviation</span><span class="metric-value">${this.formatPercent(analysis.statistical.entropy < 6.5 || analysis.statistical.entropy > 7.8 ? 20 : 0)}%</span></div>
        <div class="metric"><span class="metric-label">Data Hiding Index</span><span class="metric-value">${this.formatPercent(analysis.statistical.dataHidingIndex > 20 ? 20 : 0)}%</span></div>
        <div class="metric"><span class="metric-label">Bit Plane Distribution</span><span class="metric-value">${this.formatPercent(Math.abs(analysis.statistical.bitPlaneDistribution.bit0 - 50) > 5 ? 15 : 0)}%</span></div>
        <div class="metric"><span class="metric-label">Visual Artifacts</span><span class="metric-value">${this.formatPercent(analysis.visual.pixelDiffRate > 15 ? 15 : 0)}%</span></div>
        <div class="metric"><span class="metric-label">Structural Similarity</span><span class="metric-value">${this.formatPercent(analysis.visual.structuralSimilarity < 70 ? 5 : 0)}%</span></div>
    </div>
</body>
</html>`;
  }

  static async generateZIPExport(data: StegoReport): Promise<Blob> {
    const zip = new JSZip();

    zip.file('analysis-report.json', JSON.stringify(data, null, 2));
    zip.file('analysis-report.html', this.generateHTMLOutput(data));
    
    const csvBlob = await this.generateCSVExport(data);
    const csv = await csvBlob.text();
    zip.file('analysis-report.csv', csv);

    if (data.extractedData.hex && data.extractedData.hex.length > 0) {
      const bytes = new Uint8Array(
        data.extractedData.hex.match(/.{1,2}/g)!
        .map((byte: string) => parseInt(byte, 16))
      );
      zip.file('extracted-data.bin', bytes);
    }

    return await zip.generateAsync({ type: 'blob' });
  }

  private static getSeverityBar(severity: string): string {
    const bars: { [key: string]: string } = {
      'CRITICAL': '█▓▒░░'.repeat(10),
      'HIGH': '██▓▒░░'.repeat(10),
      'MEDIUM': '██▓▒▒░'.repeat(10),
      'LOW': '███▓▓░'.repeat(10),
    };
    return bars[severity] || bars['LOW'];
  }

  private static getRiskColor(severity: string): string {
    const colors: { [key: string]: string } = {
      'CRITICAL': '#ef4444',
      'HIGH': '#f97316',
      'MEDIUM': '#eab308',
      'LOW': '#22c55e',
    };
    return colors[severity] || colors['LOW'];
  }

  private static getRiskDescription(severity: string): string {
    const descriptions = {
      'CRITICAL': 'Strong indicators of potential steganographic activity',
      'HIGH': 'Significant indicators suggesting possible data hiding techniques',
      'MEDIUM': 'Moderate indicators of potential steganographic activity',
      'LOW': 'No strong indicators of steganographic activity detected',
    } as const;
    return descriptions[severity as keyof typeof descriptions] || descriptions['LOW'];
  }

  private static generateStatisticalSection(data: StegoReport): string {
    const analysis = data.analysis;
    if (!analysis) return '';
    
    let section = `
║  Statistical Analysis:                                                          ║
║    • Chi-Square Value: ${analysis.statistical.chiSquare.toFixed(2).padEnd(48)}║
    ║    • Entropy: ${analysis.statistical.entropy.toFixed(4).padEnd(53)}║
    ║    • Noise Level: ${analysis.statistical.noiseLevel.toFixed(4).padEnd(52)}║
    ║    • Data Hiding Index: ${analysis.statistical.dataHidingIndex.toFixed(2)}%${this.padRight('', 49)}║
    ║    • RGB Correlation: ${analysis.statistical.rgbCorrelation.toFixed(4).padEnd(47)}║`;

    section += `
║    • Brightness Mean: ${analysis.statistical.brightnessDistribution.mean.toFixed(2).padEnd(49)}║
    ║    • Brightness StdDev: ${analysis.statistical.brightnessDistribution.stdDev.toFixed(2).padEnd(47)}║`;

    return section;
  }

  private static generateRiskIndicatorsSection(data: StegoReport): string {
    const analysis = data.analysis;
    if (!analysis) return '';
    
    let section = `
║  Risk Indicators:                                                               ║`;
    
    const indicators = analysis.riskAssessment.indicators;
    for (const indicator of indicators.slice(0, 5)) {
      section += `
║    ${indicator.padEnd(68)}║`;
    }

    return section;
  }

  private static generateExtractedDataSection(data: StegoReport): string {
    let section = `
║  Extracted Data:                                                                ║
║    • Bytes Extracted: ${data.extractedData.bytes?.toString().padEnd(51) || '0'.padEnd(51)}║
    ║    • Confidence: ${data.extractedData.confidence.padEnd(47)}║
    ║    • Channels Used: ${data.extractedData.channels.join(', ').padEnd(48)}║`;

    return section;
  }

  private static generateSignatureSection(data: StegoReport): string {
    let section = `
║  Embedded Signatures:                                                           ║`;

    for (const sig of data.signatureDetection.signatures) {
      section += `
║    • ${sig.type}: ${sig.description.padEnd(54)}(Offset: ${sig.offset})${this.padRight('', 3)}║`;
    }

    if (data.signatureDetection.signatures.length === 0) {
      section += `║    ${this.padRight('No embedded signatures detected', 68)}║`;
    }

    return section;
  }

  private static padRight(str: string, length: number): string {
    return str.padEnd(length, ' ');
  }

  private static formatPercent(value: number): string {
    return `${value.toString().padStart(3)}%`;
  }
}
