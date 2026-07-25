import React from 'react';
import type { VisualAnalysis } from './types';

interface VisualAnalysisPanelProps {
  analysis: VisualAnalysis;
}

export const VisualAnalysisPanel: React.FC<VisualAnalysisPanelProps> = ({ analysis }) => {
  const getRiskLevel = (value: number, threshold: number): string => {
    if (value > threshold) return 'text-red-400';
    if (value > threshold * 0.5) return 'text-yellow-400';
    return 'text-green-400';
  };

  return (
    <div className="space-y-6 p-6">
      {/* Overall Metrics */}
      <div className="grid grid-cols-2 gap-6">
        <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
          <label className="text-sm text-gray-400 block mb-1">Pixel Difference Rate</label>
          <div className={`text-3xl font-bold ${getRiskLevel(analysis.pixelDiffRate, 15)}`}>
            {analysis.pixelDiffRate.toFixed(2)}%
          </div>
          <p className="text-xs text-gray-500 mt-1">
            Percentage of pixels with high local variation
          </p>
        </div>
        <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
          <label className="text-sm text-gray-400 block mb-1">Structural Similarity</label>
          <div className={`text-3xl font-bold ${getRiskLevel(analysis.structuralSimilarity, 80)}`}>
            {analysis.structuralSimilarity.toFixed(2)}%
          </div>
          <p className="text-xs text-gray-500 mt-1">
            Structural integrity of the image
          </p>
        </div>
        <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
          <label className="text-sm text-gray-400 block mb-1">Color Difference</label>
          <div className={`text-3xl font-bold ${getRiskLevel(analysis.colorDifference, 20)}`}>
            {analysis.colorDifference.toFixed(4)}
          </div>
          <p className="text-xs text-gray-500 mt-1">
            Average local color variation
          </p>
        </div>
        <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
          <label className="text-sm text-gray-400 block mb-1">Total Edge Density</label>
          <div className={`text-3xl font-bold ${getRiskLevel(analysis.edgeDetection.total, 5)}`}>
            {analysis.edgeDetection.total.toFixed(4)}
          </div>
          <p className="text-xs text-gray-500 mt-1">
            Overall edge detection rate
          </p>
        </div>
      </div>

      {/* Edge Detection */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-4">Edge Detection Analysis</h3>
        <div className="space-y-4">
          <div>
            <div className="flex justify-between mb-2">
              <span className="text-sm text-gray-400">Horizontal Edges</span>
              <span className="text-sm text-white">{analysis.edgeDetection.horizontal.toFixed(4)}</span>
            </div>
            <div className="w-full bg-gray-900 rounded-full h-3">
              <div
                className="bg-gradient-to-r from-blue-500 to-blue-400 h-3 rounded-full"
                style={{ width: `${(analysis.edgeDetection.horizontal / analysis.edgeDetection.total) * 100}%` }}
              />
            </div>
          </div>
          <div>
            <div className="flex justify-between mb-2">
              <span className="text-sm text-gray-400">Vertical Edges</span>
              <span className="text-sm text-white">{analysis.edgeDetection.vertical.toFixed(4)}</span>
            </div>
            <div className="w-full bg-gray-900 rounded-full h-3">
              <div
                className="bg-gradient-to-r from-green-500 to-green-400 h-3 rounded-full"
                style={{ width: `${(analysis.edgeDetection.vertical / analysis.edgeDetection.total) * 100}%` }}
              />
            </div>
          </div>
          <div>
            <div className="flex justify-between mb-2">
              <span className="text-sm text-gray-400">Diagonal Edges</span>
              <span className="text-sm text-white">{analysis.edgeDetection.diagonal.toFixed(4)}</span>
            </div>
            <div className="w-full bg-gray-900 rounded-full h-3">
              <div
                className="bg-gradient-to-r from-purple-500 to-purple-400 h-3 rounded-full"
                style={{ width: `${(analysis.edgeDetection.diagonal / analysis.edgeDetection.total) * 100}%` }}
              />
            </div>
          </div>
        </div>
      </div>

      {/* Artifact Regions */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-4">Artifact Region Analysis</h3>
        <div className="grid grid-cols-3 gap-4">
          <div className="bg-gray-900/50 rounded-lg p-4">
            <label className="text-sm text-gray-400 block mb-1">High Noise Areas</label>
            <div className={`text-2xl font-bold ${analysis.artifactRegions.highNoiseAreas > 1000 ? 'text-red-400' : 'text-green-400'}`}>
              {analysis.artifactRegions.highNoiseAreas}
            </div>
            <p className="text-xs text-gray-500 mt-1">pixels with high variation</p>
          </div>
          <div className="bg-gray-900/50 rounded-lg p-4">
            <label className="text-sm text-gray-400 block mb-1">Consistent Regions</label>
            <div className="text-2xl font-bold text-blue-400">
              {analysis.artifactRegions.consistentRegions}
            </div>
            <p className="text-xs text-gray-500 mt-1">pixels with low variation</p>
          </div>
          <div className="bg-gray-900/50 rounded-lg p-4">
            <label className="text-sm text-gray-400 block mb-1">Suspicious Regions</label>
            <div className={`text-2xl font-bold ${analysis.artifactRegions.suspiciousRegions > 500 ? 'text-red-400' : 'text-yellow-400'}`}>
              {analysis.artifactRegions.suspiciousRegions}
            </div>
            <p className="text-xs text-gray-500 mt-1">potentially manipulated</p>
          </div>
        </div>
      </div>

      {/* Risk Indicators */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-4">Visual Risk Indicators</h3>
        <div className="space-y-2">
          {analysis.pixelDiffRate > 15 && (
            <div className="flex items-center gap-3 text-sm text-red-400">
              <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
              </svg>
              High pixel difference rate detected
            </div>
          )}
          {analysis.structuralSimilarity < 70 && (
            <div className="flex items-center gap-3 text-sm text-red-400">
              <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
              </svg>
              Low structural similarity indicates potential manipulation
            </div>
          )}
          {analysis.artifactRegions.highNoiseAreas > 1000 && (
            <div className="flex items-center gap-3 text-sm text-yellow-400">
              <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
              </svg>
              Excessive high noise areas detected
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
