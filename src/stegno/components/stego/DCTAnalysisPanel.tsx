import React from 'react';
import type { DCTAnalysis } from './type-defs';

interface DCTAnalysisPanelProps {
  analysis: DCTAnalysis;
}

export const DCTAnalysisPanel: React.FC<DCTAnalysisPanelProps> = ({ analysis }) => {
  const getRiskLevel = (value: number): string => {
    if (value < 0.5) return 'text-green-400';
    if (value < 0.7) return 'text-yellow-400';
    return 'text-red-400';
  };

  return (
    <div className="space-y-6 p-6">
      {/* Frequency Energy Distribution */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-4">Frequency Energy Distribution</h3>
        <div className="space-y-4">
          <div>
            <div className="flex justify-between mb-2">
              <span className="text-sm text-gray-400">Low Frequency Energy</span>
              <span className="text-sm text-blue-400">
                {(analysis.frequencyEnergy.low * 100).toFixed(1)}%
              </span>
            </div>
            <div className="w-full bg-gray-900 rounded-full h-4">
              <div
                className="bg-gradient-to-r from-blue-500 to-blue-400 h-4 rounded-full transition-all"
                style={{ width: `${analysis.frequencyEnergy.low * 100}%` }}
              />
            </div>
            <p className="text-xs text-gray-500 mt-1">
              Contains most of the image's information and detail
            </p>
          </div>
          <div>
            <div className="flex justify-between mb-2">
              <span className="text-sm text-gray-400">Mid Frequency Energy</span>
              <span className="text-sm text-green-400">
                {(analysis.frequencyEnergy.mid * 100).toFixed(1)}%
              </span>
            </div>
            <div className="w-full bg-gray-900 rounded-full h-4">
              <div
                className="bg-gradient-to-r from-green-500 to-green-400 h-4 rounded-full transition-all"
                style={{ width: `${analysis.frequencyEnergy.mid * 100}%` }}
              />
            </div>
          </div>
          <div>
            <div className="flex justify-between mb-2">
              <span className="text-sm text-gray-400">High Frequency Energy</span>
              <span className="text-sm text-yellow-400">
                {(analysis.frequencyEnergy.high * 100).toFixed(1)}%
              </span>
            </div>
            <div className="w-full bg-gray-900 rounded-full h-4">
              <div
                className="bg-gradient-to-r from-yellow-500 to-yellow-400 h-4 rounded-full transition-all"
                style={{ width: `${analysis.frequencyEnergy.high * 100}%` }}
              />
            </div>
            <p className="text-xs text-gray-500 mt-1">
              Contains fine details and noise; potential target for data hiding
            </p>
          </div>
        </div>
      </div>

      {/* Texture Metrics */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-4">Texture Metrics</h3>
        <div className="grid grid-cols-3 gap-4">
          <div className="bg-gray-900/50 rounded-lg p-4">
            <label className="text-sm text-gray-400 block mb-1">Coarseness</label>
            <div className={`text-2xl font-bold ${getRiskLevel(analysis.textureMetrics.coarseness)}`}>
              {analysis.textureMetrics.coarseness.toFixed(4)}
            </div>
            <p className="text-xs text-gray-500 mt-1">
              1.0 = fine texture, 0.0 = uniform
            </p>
          </div>
          <div className="bg-gray-900/50 rounded-lg p-4">
            <label className="text-sm text-gray-400 block mb-1">Regularity</label>
            <div className={`text-2xl font-bold ${getRiskLevel(analysis.textureMetrics.regularity)}`}>
              {analysis.textureMetrics.regularity.toFixed(4)}
            </div>
            <p className="text-xs text-gray-500 mt-1">
              1.0 = perfectly regular, 0.0 = chaotic
            </p>
          </div>
          <div className="bg-gray-900/50 rounded-lg p-4">
            <label className="text-sm text-gray-400 block mb-1">Directionality</label>
            <div className={`text-2xl font-bold ${getRiskLevel(analysis.textureMetrics.directionality)}`}>
              {analysis.textureMetrics.directionality.toFixed(4)}
            </div>
            <p className="text-xs text-gray-500 mt-1">
              Measures orientation of textures
            </p>
          </div>
        </div>
      </div>

      {/* Spectral Irregularities */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-4">Spectral Irregularities</h3>
        <div className="grid grid-cols-2 gap-6">
          <div>
            <label className="text-sm text-gray-400 block mb-1">Spectral Irregularity Score</label>
            <div className={`text-3xl font-bold ${(analysis.spectralIrregularities.reduce((a, b) => a + b, 0) / analysis.spectralIrregularities.length) > 5000 ? 'text-red-400' : 'text-yellow-400'}`}>
              {(analysis.spectralIrregularities.reduce((a, b) => a + b, 0) / analysis.spectralIrregularities.length).toFixed(2)}
            </div>
            <p className="text-xs text-gray-500 mt-1">
              Measure of non-uniformity in frequency domain
            </p>
          </div>
          <div>
            <label className="text-sm text-gray-400 block mb-1">Compression Artifacts</label>
            <div className={`text-3xl font-bold ${analysis.compressionArtifacts > 0.15 ? 'text-red-400' : 'text-green-400'}`}>
              {(analysis.compressionArtifacts * 100).toFixed(2)}%
            </div>
            <p className="text-xs text-gray-500 mt-1">
              High values may indicate JPEG compression artifacts
            </p>
          </div>
        </div>
      </div>

      {/* Risk Assessment */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-4">DCT Analysis Risk Indicators</h3>
        <div className="space-y-2">
          {analysis.frequencyEnergy.high > 0.3 && (
            <div className="flex items-start gap-3 text-sm text-yellow-400">
              <svg className="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
              </svg>
              <span>High frequency energy may indicate potential data hiding targets</span>
            </div>
          )}
          {analysis.compressionArtifacts > 0.1 && (
            <div className="flex items-start gap-3 text-sm text-orange-400">
              <svg className="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
              </svg>
              <span>Elevated compression artifacts suggest processing history</span>
            </div>
          )}
          {analysis.textureMetrics.coarseness < 0.3 && (
            <div className="flex items-start gap-3 text-sm text-green-400">
              <svg className="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
              </svg>
              <span>Relatively fine texture - lower hiding capacity</span>
            </div>
          )}
        </div>
      </div>

      {/* Frequency Domain Interpretation */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-4">Frequency Domain Interpretation</h3>
        <div className="space-y-3">
          <div className="flex items-start gap-3">
            <div className="w-2 h-2 rounded-full bg-blue-400 mt-2 shrink-0" />
            <div className="text-sm text-gray-300">
              <span className="text-blue-400 font-semibold">Low frequencies:</span> Contain large-scale structure, smooth regions, and overall image content
            </div>
          </div>
          <div className="flex items-start gap-3">
            <div className="w-2 h-2 rounded-full bg-green-400 mt-2 shrink-0" />
            <div className="text-sm text-gray-300">
              <span className="text-green-400 font-semibold">Mid frequencies:</span> Contain textures, edges, and significant details
            </div>
          </div>
          <div className="flex items-start gap-3">
            <div className="w-2 h-2 rounded-full bg-yellow-400 mt-2 shrink-0" />
            <div className="text-sm text-gray-300">
              <span className="text-yellow-400 font-semibold">High frequencies:</span> Contain fine details, noise, and potential hiding space
            </div>
          </div>
          <div className="flex items-start gap-3">
            <div className="w-2 h-2 rounded-full bg-red-400 mt-2 shrink-0" />
            <div className="text-sm text-gray-300">
              <span className="text-red-400 font-semibold">Anomalies:</span> Significant energy in high frequencies without visible fine detail may indicate data hiding
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
