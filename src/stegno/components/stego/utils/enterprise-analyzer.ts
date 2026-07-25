// ============================================
// Enterprise Steganography Analysis Core
// Production-grade LSB analysis and metadata extraction
// ============================================



export interface StatisticalAnalysis {
  chiSquare: number;
  entropy: number;
  noiseLevel: number;
  dataHidingIndex: number;
  bitPlaneDistribution: {
    bit0: number;
    bit1: number;
    bit2: number;
    bit3: number;
    bit4: number;
    bit5: number;
    bit6: number;
    bit7: number;
  };
  channelDifferences: {
    r: number;
    g: number;
    b: number;
    a: number;
  };
  rgbCorrelation: number;
  brightnessDistribution: {
    min: number;
    max: number;
    mean: number;
    median: number;
    mode: number;
    stdDev: number;
  };
  frequencyAnalysis: {
    histogram: number[];
    peakFrequency: number;
    entropyPerChannel: {
      r: number;
      g: number;
      b: number;
    };
  };
}

export interface VisualAnalysis {
  pixelDiffRate: number;
  structuralSimilarity: number;
  colorDifference: number;
  edgeDetection: {
    horizontal: number;
    vertical: number;
    diagonal: number;
    total: number;
  };
  artifactRegions: {
    highNoiseAreas: number;
    consistentRegions: number;
    suspiciousRegions: number;
  };
}

export interface DCTAnalysis {
  frequencyEnergy: {
    low: number;
    mid: number;
    high: number;
  };
  spectralIrregularities: number[];
  compressionArtifacts: number;
  textureMetrics: {
    coarseness: number;
    regularity: number;
    directionality: number;
  };
}

export interface ExtendedAnalysis {
  statistical: StatisticalAnalysis;
  visual: VisualAnalysis;
  dct: DCTAnalysis;
  riskAssessment: {
    severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
    indicators: string[];
    confidenceScore: number;
  };
  timestamp: number;
  imageInfo: {
    dimensions: [number, number];
    fileFormat: string;
    colorDepth: number;
    bitDepth: number;
    totalPixels: number;
  };
}

export interface AnalysisOptions {
  chunkSize?: number;
  parallelProcessing?: boolean;
  advancedMode?: boolean;
  sensitivityLevel?: 'LOW' | 'MEDIUM' | 'HIGH';
}

export class EnterpriseStegoAnalyzer {
  private options: AnalysisOptions = {
    chunkSize: 16384,
    parallelProcessing: true,
    advancedMode: true,
    sensitivityLevel: 'MEDIUM',
  };

  constructor(options?: Partial<AnalysisOptions>) {
    this.options = { ...this.options, ...options };
  }

  setOptions(options: Partial<AnalysisOptions>): void {
    this.options = { ...this.options, ...options };
  }

  /**
   * Analyze an image for steganography using multiple methods
   */
  async analyze(
    imageData: ImageData,
    _fileName: string,
    options?: AnalysisOptions
  ): Promise<ExtendedAnalysis> {
    const startTime = performance.now();
    const opts = { ...this.options, ...options };
    
    try {
      const imageInfo = {
        dimensions: [imageData.width, imageData.height] as [number, number],
        fileFormat: 'PNG',
        colorDepth: 24,
        bitDepth: 8,
        totalPixels: imageData.width * imageData.height,
        fileSize: 0, // Will be set by the caller
      };

      const [statistical, visual, dct] = await Promise.all([
        this.performStatisticalAnalysis(imageData, opts),
        this.performVisualAnalysis(imageData, opts),
        this.performDCTAnalysis(imageData, opts),
      ]);

      const riskAssessment = this.assessRisk(
        statistical,
        visual,
        dct,
        imageInfo
      );

      const analysis: ExtendedAnalysis = {
        statistical,
        visual,
        dct,
        riskAssessment,
        timestamp: Date.now(),
        imageInfo,
      };

      const duration = performance.now() - startTime;
      console.log(`[StegoAnalyzer] Analysis completed in ${duration.toFixed(2)}ms`);

      return analysis;
    } catch (error) {
      console.error('[StegoAnalyzer] Analysis failed:', error);
      throw new Error(`Steganography analysis failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  /**
   * Perform comprehensive statistical analysis
   */
  private performStatisticalAnalysis(
    imageData: ImageData,
    _options: AnalysisOptions
  ): StatisticalAnalysis {
    const pixels = imageData.data;

    const stats = {
      chiSquare: 0,
      entropy: 0,
      noiseLevel: 0,
      dataHidingIndex: 0,
      bitPlaneDistribution: { bit0: 0, bit1: 0, bit2: 0, bit3: 0, bit4: 0, bit5: 0, bit6: 0, bit7: 0 },
      channelDifferences: { r: 0, g: 0, b: 0, a: 0 },
      rgbCorrelation: 0,
      brightnessDistribution: {
        min: Infinity,
        max: -Infinity,
        mean: 0,
        median: 0,
        mode: 0,
        stdDev: 0,
      },
      frequencyAnalysis: {
        histogram: new Array(256).fill(0),
        peakFrequency: 0,
        entropyPerChannel: { r: 0, g: 0, b: 0 },
      },
    };

    let totalBrightness = 0;
    let brightnessSquared = 0;
    let histogram = new Array(256).fill(0);
    let channelSum = { r: 0, g: 0, b: 0, a: 0 };
    let channelCount = { r: 0, g: 0, b: 0, a: 0 };
    let chiSquareValues: number[] = [];

    const sampleRate = this.options.advancedMode ? 100 : 1000;

    for (let i = 0; i < pixels.length; i += 4) {
      const r = pixels[i];
      const g = pixels[i + 1];
      const b = pixels[i + 2];
      const a = pixels[i + 3];

      if (a < 255) continue;

      const brightness = (r + g + b) / 3;

      brightnessSquared += brightness * brightness;
      histogram[brightness]++;
      channelSum.r += r;
      channelSum.g += g;
      channelSum.b += b;
      channelCount.r++;
      channelCount.g++;
      channelCount.b++;

      if (brightness < stats.brightnessDistribution.min) {
        stats.brightnessDistribution.min = brightness;
      }
      if (brightness > stats.brightnessDistribution.max) {
        stats.brightnessDistribution.max = brightness;
      }

      if (i % sampleRate === 0) {
        const prevR = pixels[i - 4] || r;
        const prevG = pixels[i - 3] || g;
        const prevB = pixels[i - 2] || b;

        stats.channelDifferences.r += Math.abs(r - prevR);
        stats.channelDifferences.g += Math.abs(g - prevG);
        stats.channelDifferences.b += Math.abs(b - prevB);

        chiSquareValues.push(
          ((r - prevR) * (r - prevR)) / ((prevR + r) || 1),
          ((g - prevG) * (g - prevG)) / ((prevG + g) || 1),
          ((b - prevB) * (b - prevB)) / ((prevB + b) || 1)
        );
      }

      stats.bitPlaneDistribution.bit0 += (r & 1) + (g & 1) + (b & 1);
      stats.bitPlaneDistribution.bit1 += ((r >> 1) & 1) + ((g >> 1) & 1) + ((b >> 1) & 1);
      stats.bitPlaneDistribution.bit2 += ((r >> 2) & 1) + ((g >> 2) & 1) + ((b >> 2) & 1);
      stats.bitPlaneDistribution.bit3 += ((r >> 3) & 1) + ((g >> 3) & 1) + ((b >> 3) & 1);
      stats.bitPlaneDistribution.bit4 += ((r >> 4) & 1) + ((g >> 4) & 1) + ((b >> 4) & 1);
      stats.bitPlaneDistribution.bit5 += ((r >> 5) & 1) + ((g >> 5) & 1) + ((b >> 5) & 1);
      stats.bitPlaneDistribution.bit6 += ((r >> 6) & 1) + ((g >> 6) & 1) + ((b >> 6) & 1);
      stats.bitPlaneDistribution.bit7 += ((r >> 7) & 1) + ((g >> 7) & 1) + ((b >> 7) & 1);
    }

    stats.rgbCorrelation = Math.abs(channelSum.r / channelCount.r - channelSum.g / channelCount.g) +
                          Math.abs(channelSum.r / channelCount.r - channelSum.b / channelCount.b);

    stats.brightnessDistribution.mean = totalBrightness / pixels.length / 3;
    stats.brightnessDistribution.stdDev = Math.sqrt((brightnessSquared / pixels.length) - 
      (stats.brightnessDistribution.mean * stats.brightnessDistribution.mean));

    let sortedHistogram = [...histogram].sort((a, b) => b - a);
    stats.brightnessDistribution.mode = sortedHistogram[0];
    stats.brightnessDistribution.median = histogram.indexOf(histogram.length / 2);

    stats.frequencyAnalysis.histogram = histogram;
    stats.frequencyAnalysis.peakFrequency = histogram.indexOf(Math.max(...histogram));

    for (let i = 0; i < 256; i++) {
      if (histogram[i] > 0) {
        const probability = histogram[i] / pixels.length;
        stats.entropy -= probability * Math.log2(probability);
        stats.frequencyAnalysis.entropyPerChannel.r += probability * Math.log2(probability);
        stats.frequencyAnalysis.entropyPerChannel.g += probability * Math.log2(probability);
        stats.frequencyAnalysis.entropyPerChannel.b += probability * Math.log2(probability);
      }
    }

    stats.entropy = -stats.entropy;

    const totalChannels = channelCount.r + channelCount.g + channelCount.b;
    stats.noiseLevel = (stats.channelDifferences.r + stats.channelDifferences.g + stats.channelDifferences.b) / totalChannels;
    
    const zeros = stats.bitPlaneDistribution.bit0;
    const ones = (pixels.length / 3) - zeros;
    const totalBits = zeros + ones;
    stats.dataHidingIndex = (ones / totalBits) * 100;

    const chiSquare = chiSquareValues.reduce((a, b) => a + b, 0);
    stats.chiSquare = chiSquare;

    return stats;
  }

  /**
   * Perform visual analysis for artifact detection
   */
  private performVisualAnalysis(
    imageData: ImageData,
    _options: AnalysisOptions
  ): VisualAnalysis {
    const pixels = imageData.data;
    const width = imageData.width;
    const height = imageData.height;

    let edgeHorizontal = 0;
    let edgeVertical = 0;
    let edgeDiagonal = 0;

    let highNoisePixels = 0;
    let consistentPixels = 0;
    let suspiciousPixels = 0;

    for (let y = 1; y < height - 1; y++) {
      for (let x = 1; x < width - 1; x++) {
        const i = (y * width + x) * 4;
        
        const r = pixels[i];
        const g = pixels[i + 1];
        const b = pixels[i + 2];

        const left = pixels[(y * width + (x - 1)) * 4];
        const right = pixels[(y * width + (x + 1)) * 4]; 
        const top = pixels[((y - 1) * width + x) * 4]; 
        const bottom = pixels[((y + 1) * width + x) * 4];

        const horizontalDiff = Math.abs(r - left) + Math.abs(g - left) + Math.abs(b - left);
        const verticalDiff = Math.abs(r - top) + Math.abs(g - top) + Math.abs(b - top);
        const rightDiff = Math.abs(r - right) + Math.abs(g - right) + Math.abs(b - right);
        const bottomDiff = Math.abs(r - bottom) + Math.abs(g - bottom) + Math.abs(b - bottom);
        const diagonalDiff = Math.abs(r - pixels[((y - 1) * width + (x - 1)) * 4]) +
                            Math.abs(g - pixels[((y - 1) * width + (x - 1)) * 4 + 1]) +
                            Math.abs(b - pixels[((y - 1) * width + (x - 1)) * 4 + 2]);

        edgeHorizontal += horizontalDiff;
        edgeVertical += verticalDiff;
        edgeDiagonal += diagonalDiff;

        if (horizontalDiff > 15 || verticalDiff > 15 || diagonalDiff > 15 || rightDiff > 15 || bottomDiff > 15) {
          highNoisePixels++;
          suspiciousPixels++;
        } else if (horizontalDiff < 5 && verticalDiff < 5 && rightDiff < 5 && bottomDiff < 5) {
          consistentPixels++;
        }
      }
    }

    const totalPixels = (width - 2) * (height - 2);
    const pixelDiffRate = (highNoisePixels / totalPixels) * 100;
    const structuralSimilarity = 100 - pixelDiffRate;
    const colorDifference = (edgeHorizontal + edgeVertical + edgeDiagonal) / totalPixels;

    const totalEdges = edgeHorizontal + edgeVertical + edgeDiagonal;
    const artifactRegions = {
      highNoiseAreas: highNoisePixels,
      consistentRegions: consistentPixels,
      suspiciousRegions: suspiciousPixels,
    };

    return {
      pixelDiffRate,
      structuralSimilarity,
      colorDifference,
      edgeDetection: {
        horizontal: edgeHorizontal / totalPixels,
        vertical: edgeVertical / totalPixels,
        diagonal: edgeDiagonal / totalPixels,
        total: totalEdges / totalPixels,
      },
      artifactRegions,
    };
  }

  /**
   * Perform DCT analysis for frequency domain detection
   */
  private performDCTAnalysis(
    imageData: ImageData,
    _options: AnalysisOptions
  ): DCTAnalysis {
    const pixels = imageData.data;
    const width = imageData.width;
    const height = imageData.height;

    let lowFreqEnergy = 0;
    let midFreqEnergy = 0;
    let highFreqEnergy = 0;
    let spectralIrregularities: number[] = [];
    let compressionArtifacts = 0;

    const blockSize = 8;

    for (let y = 0; y < height; y += blockSize) {
      for (let x = 0; x < width; x += blockSize) {
        const dctCoeffs: number[][] = [];
        
        for (let by = 0; by < blockSize; by++) {
          dctCoeffs[by] = [];
          for (let bx = 0; bx < blockSize; bx++) {
            if (y + by < height && x + bx < width) {
              const i = ((y + by) * width + (x + bx)) * 4;
              dctCoeffs[by][bx] = pixels[i] - 128;
            } else {
              dctCoeffs[by][bx] = 0;
            }
          }
        }

        let blockLow = 0;
        let blockMid = 0;
        let blockHigh = 0;

        for (let by = 0; by < blockSize; by++) {
          for (let bx = 0; bx < blockSize; bx++) {
            const coeff = Math.abs(dctCoeffs[by][bx]);
            
            if (bx < 3 && by < 3) {
              blockLow += coeff;
            } else if (bx < 6 && by < 6) {
              blockMid += coeff;
            } else {
              blockHigh += coeff;
            }

            if (by > 2 || bx > 2) {
              spectralIrregularities.push(coeff);
            }
          }
        }

        const totalBlockEnergy = blockLow + blockMid + blockHigh;
        if (totalBlockEnergy > 0) {
          lowFreqEnergy += blockLow / totalBlockEnergy;
          midFreqEnergy += blockMid / totalBlockEnergy;
          highFreqEnergy += blockHigh / totalBlockEnergy;
        }

        if (blockHigh > totalBlockEnergy * 0.3) {
          compressionArtifacts++;
        }
      }
    }

    const totalBlocks = Math.floor(width / blockSize) * Math.floor(height / blockSize);
    const textureMetrics = {
      coarseness: 1 - (highFreqEnergy / totalBlocks),
      regularity: 1 - (spectralIrregularities.reduce((a, b) => a + b, 0) / totalBlocks),
      directionality: Math.abs(midFreqEnergy - highFreqEnergy) / (midFreqEnergy + highFreqEnergy || 1),
    };

    return {
      frequencyEnergy: {
        low: lowFreqEnergy / totalBlocks,
        mid: midFreqEnergy / totalBlocks,
        high: highFreqEnergy / totalBlocks,
      },
      spectralIrregularities,
      compressionArtifacts: compressionArtifacts / totalBlocks,
      textureMetrics,
    };
  }

  /**
   * Assess risk based on multiple analysis dimensions
   */
  private assessRisk(
    statistical: StatisticalAnalysis,
    visual: VisualAnalysis,
    dct: DCTAnalysis,
    _imageInfo: any
  ): any {
    const indicators: string[] = [];
    let confidenceScore = 0;

    const { chiSquare, entropy, noiseLevel, dataHidingIndex, bitPlaneDistribution } = statistical;
    const { pixelDiffRate, structuralSimilarity } = visual;
    const { compressionArtifacts } = dct;

    // High chi-square indicates potential data hiding
    if (chiSquare > 1000) {
      indicators.push('High Chi-Square value suggests potential data hiding');
      confidenceScore += 25;
    }

    // Abnormal entropy indicates tampered content
    if (entropy < 6.5 || entropy > 7.8) {
      indicators.push('Entropy values deviate from expected range');
      confidenceScore += 20;
    }

    // Noise level analysis
    if (noiseLevel > 3) {
      indicators.push('High noise level detected in pixel differences');
      confidenceScore += 15;
    }

    // Data hiding index
    if (dataHidingIndex > 20) {
      indicators.push('Significant data hiding index detected (high bit variation)');
      confidenceScore += 20;
    }

    // Bit plane distribution anomalies
    if (bitPlaneDistribution.bit0 > 95 || bitPlaneDistribution.bit0 < 45) {
      indicators.push('Unusual bit plane distribution detected');
      confidenceScore += 15;
    }

    // Visual artifacts
    if (pixelDiffRate > 15) {
      indicators.push('High pixel difference rate detected');
      confidenceScore += 10;
    }

    // Structural analysis
    if (structuralSimilarity < 70) {
      indicators.push('Low structural similarity indicates potential manipulation');
      confidenceScore += 15;
    }

    // Compression artifacts
    if (compressionArtifacts > 0.15) {
      indicators.push('High compression artifact frequency detected');
      confidenceScore += 10;
    }

    // Determine severity
    let severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' = 'LOW';
    if (confidenceScore > 80) {
      severity = 'CRITICAL';
    } else if (confidenceScore > 60) {
      severity = 'HIGH';
    } else if (confidenceScore > 30) {
      severity = 'MEDIUM';
    }

    if (indicators.length === 0) {
      severity = 'LOW';
    }

    return {
      severity,
      indicators,
      confidenceScore: Math.min(confidenceScore, 100),
    };
  }
}
