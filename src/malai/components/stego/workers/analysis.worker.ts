import { computeLSBAnalysis } from '../utils/lsb';
import { computeHistogram } from '../utils/histogram';
import { computePixelStats } from '../utils/statistics';
import { computeEntropy, interpretEntropy } from '../utils/entropy';
import { computeChiSquare, interpretChiSquare } from '../utils/chiSquare';
import { extractAllBitPlanes } from '../utils/bitPlane';

export interface AnalysisWorkerRequest {
  type: 'analyze';
  pixels: Uint8ClampedArray;
  width: number;
  height: number;
  fileSize: number;
  fileName: string;
}

export interface AnalysisWorkerResponse {
  type: 'progress' | 'result' | 'error';
  stage?: string;
  progress?: number;
  message?: string;
  data?: unknown;
  error?: string;
}

self.onmessage = (e: MessageEvent<AnalysisWorkerRequest>) => {
  const request = e.data;

  if (request.type === 'analyze') {
    try {
      const { pixels, width, height } = request;

      postMessage({ type: 'progress', stage: 'Pixel Statistics', progress: 15, message: 'Computing pixel statistics...' } as AnalysisWorkerResponse);
      const pixelStats = computePixelStats(pixels);

      postMessage({ type: 'progress', stage: 'LSB Analysis', progress: 30, message: 'Performing LSB analysis...' } as AnalysisWorkerResponse);
      const lsbAnalysis = computeLSBAnalysis(pixels);

      postMessage({ type: 'progress', stage: 'Bit Plane Extraction', progress: 45, message: 'Extracting bit planes...' } as AnalysisWorkerResponse);
      const bitPlanes = extractAllBitPlanes(pixels, width, height);

      postMessage({ type: 'progress', stage: 'Histogram Analysis', progress: 60, message: 'Computing histograms...' } as AnalysisWorkerResponse);
      const histograms = computeHistogram(pixels);

      postMessage({ type: 'progress', stage: 'Entropy Analysis', progress: 75, message: 'Computing entropy...' } as AnalysisWorkerResponse);
      const rValues = pixelStats.channelDistribution.r;
      const gValues = pixelStats.channelDistribution.g;
      const bValues = pixelStats.channelDistribution.b;
      const allValues = Array.from(pixels).filter((_, i) => i % 4 !== 3);
      const overallEntropy = computeEntropy(allValues);
      const entropy = {
        overall: overallEntropy,
        r: computeEntropy(rValues),
        g: computeEntropy(gValues),
        b: computeEntropy(bValues),
        interpretation: interpretEntropy(overallEntropy),
      };

      postMessage({ type: 'progress', stage: 'Chi-Square Analysis', progress: 90, message: 'Computing Chi-Square test...' } as AnalysisWorkerResponse);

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

      const chiSquare = {
        observed: lsbR.zeroCount + lsbR.oneCount + lsbG.zeroCount + lsbG.oneCount + lsbB.zeroCount + lsbB.oneCount,
        expected: expectedR + expectedG + expectedB,
        chiSquare: avgChiSquare,
        probability: avgProbability,
        interpretation: interpretChiSquare(avgProbability),
      };

      const result = {
        pixelStats,
        lsbAnalysis,
        bitPlanes,
        histograms,
        entropy,
        chiSquare,
      };

      postMessage({ type: 'result', data: result } as AnalysisWorkerResponse);
    } catch (err) {
      postMessage({ type: 'error', error: err instanceof Error ? err.message : 'Worker analysis failed' } as AnalysisWorkerResponse);
    }
  }
};
