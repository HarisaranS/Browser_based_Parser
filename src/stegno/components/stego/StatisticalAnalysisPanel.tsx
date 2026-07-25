import React from 'react';
import type { StatisticalAnalysis } from './types';

interface StatisticalAnalysisPanelProps {
  analysis: StatisticalAnalysis;
}

export const StatisticalAnalysisPanel: React.FC<StatisticalAnalysisPanelProps> = ({ analysis }) => {
  const getRiskLevel = (value: number, threshold: number): string => {
    if (value > threshold * 2) return 'text-red-400';
    if (value > threshold) return 'text-yellow-400';
    return 'text-green-400';
  };

  return (
    <div className="space-y-6 p-6">
      {/* Chi-Square Test */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-4">Chi-Square Analysis</h3>
        <div className="grid grid-cols-2 gap-6">
          <div>
            <label className="text-sm text-gray-400 block mb-1">Chi-Square Value</label>
            <div className={`text-3xl font-bold ${getRiskLevel(analysis.chiSquare, 1000)}`}>
              {analysis.chiSquare.toFixed(2)}
            </div>
            <p className="text-xs text-gray-500 mt-1">
              Higher values indicate potential steganography
            </p>
          </div>
          <div>
            <label className="text-sm text-gray-400 block mb-1">Data Hiding Index</label>
            <div className={`text-3xl font-bold ${getRiskLevel(analysis.dataHidingIndex, 20)}`}>
              {analysis.dataHidingIndex.toFixed(2)}%
            </div>
            <p className="text-xs text-gray-500 mt-1">
              Percentage of bits modified for data hiding
            </p>
          </div>
        </div>
      </div>

      {/* Entropy */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-4">Entropy Analysis</h3>
        <div className="grid grid-cols-2 gap-6">
          <div>
            <label className="text-sm text-gray-400 block mb-1">Overall Entropy</label>
            <div className={`text-3xl font-bold ${getRiskLevel(analysis.entropy, 7.3)}`}>
              {analysis.entropy.toFixed(4)}
            </div>
            <p className="text-xs text-gray-500 mt-1">
              Expected range for natural images: 6.5-7.8
            </p>
          </div>
          <div>
            <label className="text-sm text-gray-400 block mb-1">Noise Level</label>
            <div className={`text-3xl font-bold ${getRiskLevel(analysis.noiseLevel, 3)}`}>
              {analysis.noiseLevel.toFixed(4)}
            </div>
            <p className="text-xs text-gray-500 mt-1">
              Average pixel difference across channels
            </p>
          </div>
        </div>
      </div>

      {/* Bit Plane Distribution */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-4">Bit Plane Distribution</h3>
        <div className="space-y-3">
          {[
            { name: 'Bit 0', value: analysis.bitPlaneDistribution.bit0 },
            { name: 'Bit 1', value: analysis.bitPlaneDistribution.bit1 },
            { name: 'Bit 2', value: analysis.bitPlaneDistribution.bit2 },
            { name: 'Bit 3', value: analysis.bitPlaneDistribution.bit3 },
            { name: 'Bit 4', value: analysis.bitPlaneDistribution.bit4 },
            { name: 'Bit 5', value: analysis.bitPlaneDistribution.bit5 },
            { name: 'Bit 6', value: analysis.bitPlaneDistribution.bit6 },
            { name: 'Bit 7', value: analysis.bitPlaneDistribution.bit7 },
          ].map((plane) => {
            const percent = ((plane.value / 2) * 100).toFixed(1);
            const deviation = (Math.abs(parseFloat(percent) - 50)).toFixed(1);
            const isAnomalous = parseFloat(deviation) > 5;
            
            return (
              <div key={plane.name} className="flex items-center gap-4">
                <span className="w-16 text-sm text-gray-400">{plane.name}</span>
                <div className="flex-1 bg-gray-900 rounded-full h-6 overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all ${
                      isAnomalous ? 'bg-red-500' : 'bg-gray-600'
                    }`}
                    style={{ width: `${percent}%` }}
                  />
                </div>
                <span className="w-16 text-sm text-right font-mono">
                  {percent}%
                </span>
                <span className="w-20 text-sm text-right text-gray-400">
                  Deviation: ±{deviation}%
                </span>
              </div>
            );
          })}
        </div>
      </div>

      {/* RGB Correlation */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-4">RGB Correlation Analysis</h3>
        <div className="grid grid-cols-3 gap-4">
          <div>
            <label className="text-sm text-gray-400 block mb-1">R Channel</label>
            <div className="text-2xl font-bold text-red-400">
              {analysis.channelDifferences.r.toFixed(4)}
            </div>
          </div>
          <div>
            <label className="text-sm text-gray-400 block mb-1">G Channel</label>
            <div className="text-2xl font-bold text-green-400">
              {analysis.channelDifferences.g.toFixed(4)}
            </div>
          </div>
          <div>
            <label className="text-sm text-gray-400 block mb-1">B Channel</label>
            <div className="text-2xl font-bold text-blue-400">
              {analysis.channelDifferences.b.toFixed(4)}
            </div>
          </div>
        </div>
        <div className="mt-4 pt-4 border-t border-gray-700">
          <label className="text-sm text-gray-400 block mb-1">Overall RGB Correlation</label>
          <div className="text-3xl font-bold text-purple-400">
            {analysis.rgbCorrelation.toFixed(4)}
          </div>
          <p className="text-xs text-gray-500 mt-1">
            Lower values indicate more uniform color distribution
          </p>
        </div>
      </div>

      {/* Brightness Distribution */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-4">Brightness Distribution</h3>
        <div className="grid grid-cols-2 gap-6">
          <div>
            <label className="text-sm text-gray-400 block mb-1">Mean Brightness</label>
            <div className="text-2xl font-bold text-yellow-400">
              {analysis.brightnessDistribution.mean.toFixed(2)}
            </div>
          </div>
          <div>
            <label className="text-sm text-gray-400 block mb-1">Standard Deviation</label>
            <div className={`text-2xl font-bold ${getRiskLevel(analysis.brightnessDistribution.stdDev, 50)}`}>
              {analysis.brightnessDistribution.stdDev.toFixed(2)}
            </div>
          </div>
          <div>
            <label className="text-sm text-gray-400 block mb-1">Min Brightness</label>
            <div className="text-2xl font-bold text-gray-400">
              {analysis.brightnessDistribution.min.toFixed(2)}
            </div>
          </div>
          <div>
            <label className="text-sm text-gray-400 block mb-1">Max Brightness</label>
            <div className="text-2xl font-bold text-gray-400">
              {analysis.brightnessDistribution.max.toFixed(2)}
            </div>
          </div>
        </div>
      </div>

      {/* Frequency Analysis */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-4">Frequency Analysis</h3>
        <div className="grid grid-cols-3 gap-4">
          <div>
            <label className="text-sm text-gray-400 block mb-1">R Channel Entropy</label>
            <div className="text-2xl font-bold text-red-400">
              {analysis.frequencyAnalysis.entropyPerChannel.r.toFixed(4)}
            </div>
          </div>
          <div>
            <label className="text-sm text-gray-400 block mb-1">G Channel Entropy</label>
            <div className="text-2xl font-bold text-green-400">
              {analysis.frequencyAnalysis.entropyPerChannel.g.toFixed(4)}
            </div>
          </div>
          <div>
            <label className="text-sm text-gray-400 block mb-1">B Channel Entropy</label>
            <div className="text-2xl font-bold text-blue-400">
              {analysis.frequencyAnalysis.entropyPerChannel.b.toFixed(4)}
            </div>
          </div>
        </div>
        <div className="mt-4 pt-4 border-t border-gray-700">
          <label className="text-sm text-gray-400 block mb-1">Peak Frequency</label>
          <div className="text-3xl font-bold text-cyan-400">
            {analysis.frequencyAnalysis.peakFrequency}
          </div>
          <p className="text-xs text-gray-500 mt-1">
            Most common brightness value in the image
          </p>
        </div>
      </div>
    </div>
  );
};
