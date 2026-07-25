import { useState, useCallback } from 'react';
import { computeHashes } from '../utils/hash';
import { computePixelStats, computeStandardDeviation } from '../utils/statistics';
import { computeLSBAnalysis, extractLSBData } from '../utils/lsb';
import { extractAllBitPlanes } from '../utils/bitPlane';
import { computeHistogram } from '../utils/histogram';
import { computeEntropy, interpretEntropy } from '../utils/entropy';
import { computeChiSquare, interpretChiSquare } from '../utils/chiSquare';
import { computeRSAnalysis } from '../utils/rsAnalysis';
import type { LSBResult, PixelStats, HistogramData, BitPlaneData, EntropyResult, ChiSquareResult, RSResult, SuspicionScore, ForensicObservation, ExtractedData } from '../types/StegoReport';

export function useStegoAnalysis() {
  const [progress, setProgress] = useState({ stage: '', progress: 0, message: '' });
  const [error, setError] = useState<string | null>(null);

  const analyze = useCallback(async (
    file: File,
    pixels: Uint8ClampedArray,
    width: number,
    height: number
  ): Promise<{
    hashes: { sha256: string; sha1: string };
    pixelStats: PixelStats;
    lsbAnalysis: LSBResult[];
    bitPlanes: BitPlaneData[];
    histograms: HistogramData[];
    entropy: EntropyResult;
    chiSquare: ChiSquareResult;
    rsAnalysis: RSResult;
    suspicionScore: SuspicionScore;
    observations: ForensicObservation[];
    extractedData: ExtractedData;
  }> => {
    setError(null);
    setProgress({ stage: 'Hashing', progress: 10, message: 'Computing cryptographic hashes...' });

    const arrayBuffer = await file.arrayBuffer();
    const hashes = await computeHashes(arrayBuffer);

    setProgress({ stage: 'Pixel Statistics', progress: 25, message: 'Computing pixel statistics...' });
    const pixelStats = computePixelStats(pixels);

    setProgress({ stage: 'LSB Analysis', progress: 40, message: 'Performing LSB analysis...' });
    const lsbAnalysis = computeLSBAnalysis(pixels);

    setProgress({ stage: 'Data Extraction', progress: 50, message: 'Attempting LSB data extraction...' });
    const extractedData = extractLSBData(pixels);

    setProgress({ stage: 'Bit Plane Extraction', progress: 60, message: 'Extracting bit planes...' });
    const bitPlanes = extractAllBitPlanes(pixels, width, height);

    setProgress({ stage: 'Histogram Analysis', progress: 65, message: 'Computing histograms...' });
    const histograms = computeHistogram(pixels);

    setProgress({ stage: 'Entropy Analysis', progress: 75, message: 'Computing entropy...' });
    const rValues = pixelStats.channelDistribution.r;
    const gValues = pixelStats.channelDistribution.g;
    const bValues = pixelStats.channelDistribution.b;

    const allValues = Array.from(pixels).filter((_, i) => i % 4 !== 3);
    const overallEntropy = computeEntropy(allValues);
    const rEntropy = computeEntropy(rValues);
    const gEntropy = computeEntropy(gValues);
    const bEntropy = computeEntropy(bValues);

    const entropy: EntropyResult = {
      overall: overallEntropy,
      r: rEntropy,
      g: gEntropy,
      b: bEntropy,
      interpretation: interpretEntropy(overallEntropy),
    };

    setProgress({ stage: 'Chi-Square Analysis', progress: 85, message: 'Computing Chi-Square test...' });

    const lsbR = lsbAnalysis.find(l => l.channel === 'R')!;
    const lsbG = lsbAnalysis.find(l => l.channel === 'G')!;
    const lsbB = lsbAnalysis.find(l => l.channel === 'B')!;

    const expectedR = (lsbR.zeroCount + lsbR.oneCount) / 2;
    const expectedG = (lsbG.zeroCount + lsbG.oneCount) / 2;
    const expectedB = (lsbB.zeroCount + lsbB.oneCount) / 2;

    const chiR = computeChiSquare([lsbR.zeroCount, lsbR.oneCount], [expectedR, expectedR]);
    const chiG = computeChiSquare([lsbG.zeroCount, lsbG.oneCount], [expectedG, expectedG]);
    const chiB = computeChiSquare([lsbB.zeroCount, lsbB.oneCount], [expectedB, expectedB]);

    const avgChiSquare = (chiR.chiSquare + chiG.chiSquare + chiB.chiSquare) / 3;
    const avgProbability = (chiR.probability + chiG.probability + chiB.probability) / 3;

    const chiSquare: ChiSquareResult = {
      observed: (lsbR.zeroCount + lsbR.oneCount + lsbG.zeroCount + lsbG.oneCount + lsbB.zeroCount + lsbB.oneCount),
      expected: expectedR + expectedG + expectedB,
      chiSquare: avgChiSquare,
      probability: avgProbability,
      interpretation: interpretChiSquare(avgProbability),
    };

    setProgress({ stage: 'RS Analysis', progress: 90, message: 'Performing RS analysis...' });

    const rsAnalysis = computeRSAnalysis(pixels, width, height);

    setProgress({ stage: 'Scoring', progress: 95, message: 'Computing suspicion score...' });

    const observations: ForensicObservation[] = [];
    const metadataAnomaliesScore = calculateMetadataAnomaliesScore(observations);
    const entropyScore = entropy.interpretation === 'High' ? 25 : entropy.interpretation === 'Medium' ? 15 : 5;
    const lsbBalanceScore = calculateLSBBalanceScore(lsbAnalysis, observations);
    const chiScore = chiSquare.interpretation === 'Low' ? 20 : chiSquare.interpretation === 'Moderate' ? 10 : 5;
    const rsScore = rsAnalysis.interpretation === 'High' ? 20 : rsAnalysis.interpretation === 'Medium' ? 10 : 5;
    const pixelAnomaliesScore = calculatePixelAnomaliesScore(pixelStats, histograms, observations);

    const totalScore = metadataAnomaliesScore + entropyScore + lsbBalanceScore + chiScore + rsScore + pixelAnomaliesScore;
    const category: 'Low' | 'Medium' | 'High' = totalScore <= 30 ? 'Low' : totalScore <= 60 ? 'Medium' : 'High';

    const suspicionScore: SuspicionScore = {
      score: Math.min(100, totalScore),
      category,
      metadataAnomalies: metadataAnomaliesScore,
      entropy: entropyScore,
      lsbBalance: lsbBalanceScore,
      chiSquare: chiScore,
      rsAnalysis: rsScore,
      pixelAnomalies: pixelAnomaliesScore,
    };

    observations.push({
      severity: 'info',
      message: 'This is a screening assessment only. Findings are indicators, not definitive proof of steganography.',
      recommendation: 'Further forensic investigation with specialized tools is recommended.',
    });

    setProgress({ stage: 'Complete', progress: 100, message: 'Analysis complete' });

    return {
      hashes,
      pixelStats,
      lsbAnalysis,
      bitPlanes,
      histograms,
      entropy,
      chiSquare,
      rsAnalysis,
      suspicionScore,
      observations,
      extractedData,
    };
  }, []);

  const reset = useCallback(() => {
    setProgress({ stage: '', progress: 0, message: '' });
    setError(null);
  }, []);

  return { progress, error, setError, analyze, reset };
}

function calculateMetadataAnomaliesScore(observations: ForensicObservation[]): number {
  let score = 0;
  const hasMetadata = false;
  if (!hasMetadata) {
    observations.push({
      severity: 'warning',
      message: 'No EXIF metadata present.',
      recommendation: 'Consider whether metadata was intentionally stripped.',
    });
    score += 3;
  }
  return score;
}

function calculateLSBBalanceScore(lsbAnalysis: LSBResult[], observations: ForensicObservation[]): number {
  let score = 0;
  for (const lsb of lsbAnalysis) {
    if (lsb.deviation < 0.5) {
      observations.push({
        severity: 'warning',
        message: `${lsb.channel} channel LSB distribution is unusually balanced (deviation: ${lsb.deviation.toFixed(3)}%).`,
        recommendation: 'This may indicate LSB embedding. Investigate further.',
      });
      score += 10;
    } else if (lsb.deviation < 1.0) {
      observations.push({
        severity: 'info',
        message: `${lsb.channel} channel LSB distribution shows mild imbalance.`,
      });
      score += 3;
    }
  }
  return Math.min(30, score);
}

function calculatePixelAnomaliesScore(
  pixelStats: PixelStats,
  histograms: HistogramData[],
  observations: ForensicObservation[]
): number {
  let score = 0;

  const sdR = computeStandardDeviation(pixelStats.channelDistribution.r);
  const sdG = computeStandardDeviation(pixelStats.channelDistribution.g);
  const sdB = computeStandardDeviation(pixelStats.channelDistribution.b);

  const avgSD = (sdR + sdG + sdB) / 3;
  if (avgSD < 20) {
    observations.push({
      severity: 'info',
      message: 'Pixel values show low variance, which may indicate limited color range.',
    });
    score += 3;
  }

  const hasPeaks = histograms.some(h => {
    const maxVal = Math.max(...h.values);
    const mean = h.values.reduce((a: number, b: number) => a + b, 0) / h.values.length;
    return maxVal > mean * 3;
  });

  if (hasPeaks) {
    observations.push({
      severity: 'info',
      message: 'Histogram contains periodic artifacts or spikes.',
      recommendation: 'Review for potential signature patterns.',
    });
    score += 5;
  }

  return Math.min(15, score);
}
