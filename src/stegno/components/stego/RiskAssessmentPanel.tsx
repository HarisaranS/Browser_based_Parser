import React from 'react';
import type { RiskAssessment } from './types';

interface RiskAssessmentPanelProps {
  risk: RiskAssessment;
}

export const RiskAssessmentPanel: React.FC<RiskAssessmentPanelProps> = ({ risk }) => {
  const getSeverityColor = (severity: RiskAssessment['severity']) => {
    switch (severity) {
      case 'CRITICAL':
        return 'bg-red-500';
      case 'HIGH':
        return 'bg-orange-500';
      case 'MEDIUM':
        return 'bg-yellow-500';
      case 'LOW':
        return 'bg-green-500';
    }
  };

  const getSeverityText = (severity: RiskAssessment['severity']) => {
    switch (severity) {
      case 'CRITICAL':
        return 'CRITICAL';
      case 'HIGH':
        return 'HIGH';
      case 'MEDIUM':
        return 'MEDIUM';
      case 'LOW':
        return 'LOW';
    }
  };

  const getRiskDescription = (severity: RiskAssessment['severity']) => {
    switch (severity) {
      case 'CRITICAL':
        return 'Strong indicators of potential steganographic activity or image manipulation';
      case 'HIGH':
        return 'Significant indicators suggesting possible data hiding techniques';
      case 'MEDIUM':
        return 'Moderate indicators of potential steganographic activity';
      case 'LOW':
        return 'No strong indicators of steganographic activity detected';
    }
  };

  return (
    <div className="space-y-6 p-6">
      {/* Severity Indicator */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-lg font-semibold text-white mb-2">Overall Risk Assessment</h3>
            <p className="text-sm text-gray-400">{getRiskDescription(risk.severity)}</p>
          </div>
          <div className="flex flex-col items-end">
            <div className="flex items-center gap-2 mb-2">
              <span className="text-sm text-gray-400">Confidence:</span>
              <span className="text-2xl font-bold text-cyan-400">
                {risk.confidenceScore}%
              </span>
            </div>
            <div className={`w-32 h-4 bg-gray-900 rounded-full overflow-hidden`}>
              <div
                className={`h-full transition-all ${getSeverityColor(risk.severity)}`}
                style={{ width: `${risk.confidenceScore}%` }}
              />
            </div>
          </div>
        </div>

        {/* Severity Badge */}
        <div className="flex items-center gap-3">
          <div className={`w-4 h-4 rounded-full ${getSeverityColor(risk.severity)} animate-pulse`} />
          <span className={`text-3xl font-bold ${getSeverityColor(risk?.severity || 'LOW').replace('bg-', 'text-')}`}>
            {getSeverityText(risk.severity)}
          </span>
        </div>
      </div>

      {/* Risk Factors */}
      {risk.indicators.length > 0 && (
        <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
          <h3 className="text-lg font-semibold text-white mb-4">Risk Indicators</h3>
          <div className="space-y-3">
            {risk.indicators.map((indicator: string, index: number) => (
              <div key={index} className="flex items-start gap-3">
                <div className="w-6 h-6 rounded-full bg-blue-500/20 flex items-center justify-center shrink-0 mt-0.5">
                  <svg className="w-4 h-4 text-blue-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 5l7 7-7 7" />
                  </svg>
                </div>
                <div className="text-sm text-gray-300 flex-1">
                  {indicator}
                </div>
                <div className="w-3 h-3 rounded-full bg-blue-500/40" />
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Risk Breakdown */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-4">Risk Factor Breakdown</h3>
        <div className="space-y-3">
          {risk.indicators.some(i => i.toLowerCase().includes('javascript') || i.toLowerCase().includes('macro') || i.toLowerCase().includes('zip') || i.toLowerCase().includes('zero-width') || i.toLowerCase().includes('script')) ? (
            // Non-image format factors
            [
              { name: 'Active Scripting / Macros', value: risk.indicators.some(i => i.toLowerCase().includes('javascript') || i.toLowerCase().includes('macro')) ? 45 : 0 },
              { name: 'Hidden Files & Directories', value: risk.indicators.some(i => i.toLowerCase().includes('embedded') || i.toLowerCase().includes('zip') || i.toLowerCase().includes('traversal')) ? 35 : 0 },
              { name: 'Unicode / Obfuscation', value: risk.indicators.some(i => i.toLowerCase().includes('zero-width') || i.toLowerCase().includes('homoglyph')) ? 20 : 0 }
            ].map((factor, index) => (
              <div key={index}>
                <div className="flex justify-between mb-1">
                  <span className="text-sm text-gray-400">{factor.name}</span>
                  <span className="text-sm text-gray-300">{factor.value}%</span>
                </div>
                <div className="w-full bg-gray-900 rounded-full h-2">
                  <div
                    className={`h-2 rounded-full transition-all ${
                      factor.value > 0 ? 'bg-gradient-to-r from-red-500 to-orange-500' : 'bg-gray-700'
                    }`}
                    style={{ width: `${factor.value}%` }}
                  />
                </div>
              </div>
            ))
          ) : (
            // Original image factors
            [
              { name: 'Chi-Square Analysis', value: risk?.indicators?.some(i => i.includes('Chi-Square')) ? 25 : 0 },
              { name: 'Entropy Deviation', value: risk?.indicators?.some(i => i.includes('Entropy')) ? 20 : 0 },
              { name: 'Data Hiding Index', value: risk?.indicators?.some(i => i.includes('data hiding')) ? 20 : 0 },
              { name: 'Bit Plane Distribution', value: risk?.indicators?.some(i => i.includes('bit plane')) ? 15 : 0 },
              { name: 'Visual Artifacts', value: risk?.indicators?.some(i => i.includes('visual') || i.includes('pixel')) ? 15 : 0 },
              { name: 'Structural Similarity', value: risk?.indicators?.some(i => i.includes('structural')) ? 5 : 0 },
            ].map((factor: { name: string; value: number }, index: number) => (
              <div key={index}>
                <div className="flex justify-between mb-1">
                  <span className="text-sm text-gray-400">{factor.name}</span>
                  <span className="text-sm text-gray-300">{factor.value}%</span>
                </div>
                <div className="w-full bg-gray-900 rounded-full h-2">
                  <div
                    className={`h-2 rounded-full transition-all ${
                      factor.value > 0 ? 'bg-gradient-to-r from-red-500 to-orange-500' : 'bg-gray-700'
                    }`}
                    style={{ width: `${factor.value}%` }}
                  />
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Recommendations */}
      <div className="bg-gray-800/50 border border-gray-700 rounded-lg p-4">
        <h3 className="text-lg font-semibold text-white mb-4">Recommendations</h3>
        <div className="space-y-2">
          {risk.severity === 'CRITICAL' && (
            <>
              <div className="flex items-start gap-3 text-sm text-red-400">
                <svg className="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
                </svg>
                <span>Perform advanced analysis using DCT and wavelet transforms</span>
              </div>
              <div className="flex items-start gap-3 text-sm text-red-400">
                <svg className="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
                </svg>
                <span>Extract and analyze binary payloads with signature detection</span>
              </div>
              <div className="flex items-start gap-3 text-sm text-red-400">
                <svg className="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
                </svg>
                <span>Compare with original (if available) using structural similarity metrics</span>
              </div>
            </>
          )}
          {risk.severity === 'HIGH' && (
            <>
              <div className="flex items-start gap-3 text-sm text-orange-400">
                <svg className="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
                </svg>
                <span>Continue with advanced analysis techniques</span>
              </div>
              <div className="flex items-start gap-3 text-sm text-orange-400">
                <svg className="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
                </svg>
                <span>Examine extracted binary payloads for hidden documents</span>
              </div>
            </>
          )}
          {risk.severity === 'MEDIUM' && (
            <>
              <div className="flex items-start gap-3 text-sm text-yellow-400">
                <svg className="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
                </svg>
                <span>Consider performing comparative analysis with similar images</span>
              </div>
              <div className="flex items-start gap-3 text-sm text-yellow-400">
                <svg className="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
                </svg>
                <span>Check for common steganography techniques</span>
              </div>
            </>
          )}
          {risk.severity === 'LOW' && (
            <>
              <div className="flex items-start gap-3 text-sm text-green-400">
                <svg className="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
                </svg>
                <span>No strong indicators of steganographic activity</span>
              </div>
              <div className="flex items-start gap-3 text-sm text-green-400">
                <svg className="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
                </svg>
                <span>Continue with standard image analysis</span>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
