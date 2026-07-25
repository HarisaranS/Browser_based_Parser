import React, { useState, useCallback } from 'react';
import type { 
  StegoReport, 
  AnalysisOptions,
  LsbAnalysis,
  ExtractedData
} from './type-defs';

// @ts-ignore - fs is dynamically imported only in Node.js environment

// Declare Node.js types for browser compatibility
declare const fs: any;
import { EnterpriseStegoAnalyzer } from './utils/enterprise-analyzer';
import { extractLSBData, computeLSBAnalysis } from './utils/lsb';
import { SignatureDetector } from './utils/signature-detector';
import { analyzeImageFormat } from './utils/image-format-analyzer';

import { EnhancedExtractedDataPanel } from './EnhancedExtractedDataPanel';
import { StatisticalAnalysisPanel } from './StatisticalAnalysisPanel';
import { VisualAnalysisPanel } from './VisualAnalysisPanel';
import { RiskAssessmentPanel } from './RiskAssessmentPanel';
import { DCTAnalysisPanel } from './DCTAnalysisPanel';
import StegoMetadataViewer from './StegoMetadataViewer';
import StegoEvidenceReportGenerator from './StegoEvidenceReportGenerator';

export type TabType = 
  | 'overview' 
  | 'statistical' 
  | 'visual' 
  | 'dct' 
  | 'extracted' 
  | 'risk' 
  | 'bitplane' 
  | 'report'
  | 'metadata'
  | 'evidence';

interface SteganographyQuickCheckProps {
  onDataProcessed?: (report: StegoReport) => void;
}

export const EnterpriseSteganographyQuickCheck: React.FC<SteganographyQuickCheckProps> = ({ onDataProcessed }) => {
  const [activeTab, setActiveTab] = useState<TabType>('overview');
  const [report, setReport] = useState<StegoReport | null>(null);
  const [isProcessing, setIsProcessing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [options] = useState<AnalysisOptions>({
    chunkSize: 16384,
    parallelProcessing: true,
    advancedMode: true,
    sensitivityLevel: 'MEDIUM',
    enableDCT: true,
    enableVisualAnalysis: true,
    enableStatisticalAnalysis: true,
  });

  const handleFileUpload = useCallback(async (file: File) => {
    if (isProcessing) return;

    try {
      setIsProcessing(true);
      setError(null);
      
      const startTime = performance.now();

      if (!file.type.startsWith('image/')) {
        throw new Error('Please upload an image file (PNG, BMP, JPEG, or GIF)');
      }

      const img = new Image();
      const imgDataUrl = URL.createObjectURL(file);
      
      await new Promise((resolve, reject) => {
        img.onload = () => resolve(null);
        img.onerror = () => reject(new Error('Failed to load image'));
        img.src = imgDataUrl;
      });

      const canvas = document.createElement('canvas');
      canvas.width = img.width;
      canvas.height = img.height;
      const ctx = canvas.getContext('2d');
      
      if (!ctx) {
        throw new Error('Failed to create canvas context');
      }

      ctx.drawImage(img, 0, 0);
      const imageData = ctx.getImageData(0, 0, img.width, img.height);
      URL.revokeObjectURL(imgDataUrl);

      const analyzer = new EnterpriseStegoAnalyzer(options);
      const extendedAnalysis = await analyzer.analyze(imageData, file.name);
      
      const formatAnalysis = await analyzeImageFormat(file, imageData);
      
      extendedAnalysis.riskAssessment = {
        severity: formatAnalysis.riskSeverity,
        confidenceScore: formatAnalysis.riskScore,
        indicators: [
          ...formatAnalysis.suspiciousPatterns,
          ...(formatAnalysis.lsbEntropy > 7.85 ? [`High LSB Entropy: ${formatAnalysis.lsbEntropy.toFixed(4)}`] : [])
        ]
      };

      const lsbResults = computeLSBAnalysis(imageData.data);
      
      const lsbAnalysis: LsbAnalysis = {
        channel: 'r',
        zeroPercent: lsbResults[0]?.zeroPercent || 0,
        onePercent: lsbResults[0]?.onePercent || 0,
        deviation: lsbResults[0]?.deviation || 0,
        confidence: 0,
        dataBits: 0,
        hidingCapacity: 0,
      };
      
      const extractedData = extractLSBData(imageData.data);
      
      const signatureDetector = new SignatureDetector(new Uint8Array(
        new Uint8Array(
          extractedData.hex.match(/.{1,2}/g)!
          .map(byte => parseInt(byte, 16))
        ).buffer
      ));
      const signatures = signatureDetector.detectSignatures();
      
      const dataWithSignatures: ExtractedData = {
        ...extractedData,
        signatures: [...extractedData.signatures.map(sig => ({
          ...sig,
          confidence: 0.5,
          type: sig.type.toUpperCase() as 'PE' | 'ELF' | 'MACHO' | 'ZIP' | 'GZIP' | 'PDF' | '7Z' | 'TAR' | 'XZ' | 'BZ2' | 'JAR' | 'WAR' | 'EXE' | 'DLL' | 'SO' | 'DYLIB'
        })), ...signatures.map(sig => ({
          ...sig,
          type: sig.type.toUpperCase() as 'PE' | 'ELF' | 'MACHO' | 'ZIP' | 'GZIP' | 'PDF' | '7Z' | 'TAR' | 'XZ' | 'BZ2' | 'JAR' | 'WAR' | 'EXE' | 'DLL' | 'SO' | 'DYLIB'
        }))],
        confidence: extractedData.confidence.toLowerCase() as 'high' | 'medium' | 'low',
        channels: ['R', 'G', 'B'] as ('R' | 'G' | 'B' | 'A')[],
      };

      const completeReport: StegoReport = {
        fileName: file.name,
        fileSize: file.size,
        fileType: file.type,
        fileCategory: formatAnalysis.format,
        dimensions: {
          width: img.width,
          height: img.height,
          aspectRatio: img.width / img.height,
        },
        totalPixels: img.width * img.height,
        analysis: extendedAnalysis,
        lsbAnalysis,
        extractedData: dataWithSignatures,
        rsAnalysis: {
          rValue: 7,
          sValue: 11,
          pValue: 0,
          stegoRatio: 0.5,
          detectionThreshold: 0.01,
          stegoDetected: false,
        },
        bitPlanes: [],
        histograms: [],
        pixelStats: {
          min: 0,
          max: 255,
          mean: 127,
          median: 128,
          mode: 0,
          stdDev: 0,
          skewness: 0,
          kurtosis: 0,
        },
        entropy: formatAnalysis.wholeImageEntropy,
        analystNotes: '',
        processingTime: performance.now() - startTime,
        signatureDetection: {
          detected: signatures.length > 0,
          signatures,
        },
      };

      setReport(completeReport);
      setActiveTab('overview');
      onDataProcessed?.(completeReport);
      
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Analysis failed');
      console.error('[SteganographyQuickCheck] Error:', err);
    } finally {
      setIsProcessing(false);
    }
  }, [isProcessing, options, onDataProcessed]);

  const handleTabChange = (tab: TabType) => {
    setActiveTab(tab);
  };

  const tabs = [
    { id: 'overview' as TabType, label: 'Overview', icon: '📊' },
    { id: 'statistical' as TabType, label: 'Statistical Analysis', icon: '📈' },
    { id: 'visual' as TabType, label: 'Visual Analysis', icon: '👁️' },
    { id: 'dct' as TabType, label: 'DCT Analysis', icon: '🎯' },
    { id: 'extracted' as TabType, label: 'Extracted Data', icon: '📥' },
    { id: 'risk' as TabType, label: 'Risk Assessment', icon: '⚠️' },
    { id: 'bitplane' as TabType, label: 'Bit Planes', icon: '🎛️' },
    { id: 'metadata' as TabType, label: 'Metadata Viewer', icon: '📋' },
    { id: 'evidence' as TabType, label: 'Evidence Report', icon: '📄' },
  ];

  const tabsIcons: Record<string, string> = {
    overview: '📊',
    statistical: '📈',
    visual: '👁️',
    dct: '🎯',
    extracted: '📥',
    risk: '⚠️',
    bitplane: '🎛️',
    metadata: '📋',
    evidence: '📄',
  };

  const fileAccept = 'image/png,image/bmp,image/jpeg,image/gif';

  const handleFileInputChange = useCallback((e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) handleFileUpload(file);
  }, [handleFileUpload]);

  return (
    <div className="min-h-screen bg-gray-950 text-white">
      {/* Header */}
      <div className="bg-gray-900/80 backdrop-blur border-b border-gray-800 sticky top-0 z-50">
        <div className="max-w-7xl mx-auto px-6 py-4">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-2xl font-extrabold tracking-tight text-white flex items-center gap-2">
                PWNDORA <span className="text-xs font-mono px-2 py-0.5 rounded bg-blue-500/10 text-blue-400 border border-blue-500/20">Image Steganography</span>
              </h1>
              <p className="text-xs text-gray-400 mt-1">
                PNG / BMP / JPEG / GIF forensic LSB analysis & metadata extraction
              </p>
            </div>
            <div className="flex gap-4">
              <label className="flex items-center gap-2 px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg cursor-pointer transition-colors shadow-lg shadow-blue-500/20 font-medium text-sm">
                <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-8l-4-4m0 0L8 8m4-4v12" />
                </svg>
                <span>Upload Image</span>
                <input
                  type="file"
                  accept={fileAccept}
                  onChange={handleFileInputChange}
                  className="hidden"
                />
              </label>
            </div>
          </div>
        </div>
      </div>

      {/* Error Display */}
      {error && (
        <div className="mx-6 mt-4 p-4 bg-red-900/20 border border-red-500/30 rounded-lg">
          <div className="flex items-center gap-3">
            <svg className="w-6 h-6 text-red-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
            </svg>
            <span className="text-red-400">{error}</span>
          </div>
        </div>
      )}

      {/* Processing Indicator */}
      {isProcessing && (
        <div className="mx-6 mt-4 p-4 bg-blue-900/20 border border-blue-500/30 rounded-lg">
          <div className="flex items-center gap-3">
            <div className="w-6 h-6 border-2 border-blue-400 border-t-transparent rounded-full animate-spin" />
            <span className="text-blue-400">Analyzing image...</span>
          </div>
        </div>
      )}

      {/* Tab Navigation */}
      {report && !error && (
        <div className="max-w-7xl mx-auto px-6">
          <div className="flex items-center gap-2 mt-6 overflow-x-auto pb-2">
            {tabs.map((tab) => (
              <button
                key={tab.id}
                onClick={() => handleTabChange(tab.id)}
                className={`flex items-center gap-2 px-4 py-2 rounded-lg transition-all ${
                  activeTab === tab.id
                    ? 'bg-blue-600 text-white'
                    : 'bg-gray-800 text-gray-400 hover:bg-gray-700'
                }`}
              >
                <span>{tabsIcons[tab.id]}</span>
                <span>{tab.label}</span>
              </button>
            ))}
          </div>

          {/* Tab Content */}
          <div className="mt-6">
            {activeTab === 'overview' && (
              <div className="bg-gray-900 rounded-lg border border-gray-800 overflow-hidden">
                <div className="p-6">
                  <div className="flex items-center justify-between mb-6">
                    <h2 className="text-2xl font-bold">Overview</h2>
                    <span className="text-sm text-gray-400">
                      Processing time: {report.processingTime.toFixed(2)}ms
                    </span>
                  </div>
                  
                  <div className="grid grid-cols-4 gap-4 mb-6">
                    <div className="bg-gray-800/50 rounded-lg p-4">
                      <label className="text-sm text-gray-400 block mb-1">File Name</label>
                      <div className="text-sm font-semibold truncate">{report.fileName}</div>
                    </div>
                    <div className="bg-gray-800/50 rounded-lg p-4">
                      <label className="text-sm text-gray-400 block mb-1">File Size</label>
                      <div className="text-sm font-semibold">{(report.fileSize / 1024).toFixed(2)} KB</div>
                    </div>
                    <div className="bg-gray-800/50 rounded-lg p-4">
                      <label className="text-sm text-gray-400 block mb-1">Format</label>
                      <div className="text-sm font-semibold">{report.fileCategory}</div>
                    </div>
                    <div className="bg-gray-800/50 rounded-lg p-4">
                      <label className="text-sm text-gray-400 block mb-1">Dimensions</label>
                      <div className="text-sm font-semibold">{report.dimensions?.width ?? 0} × {report.dimensions?.height ?? 0}</div>
                    </div>
                  </div>

                  {report.analysis && (
                    <div className="grid grid-cols-2 gap-4 mb-6">
                      <div className="bg-gray-800/50 rounded-lg p-4">
                        <label className="text-sm text-gray-400 block mb-1">Entropy</label>
                        <div className={`text-3xl font-bold ${report.analysis.statistical.entropy < 6.5 ? 'text-red-400' : 'text-green-400'}`}>
                          {report.analysis.statistical.entropy.toFixed(4)}
                        </div>
                        <p className="text-xs text-gray-500 mt-1">
                          LSB + whole-image entropy analysis
                        </p>
                      </div>
                      <div className="bg-gray-800/50 rounded-lg p-4">
                        <label className="text-sm text-gray-400 block mb-1">Risk Score</label>
                        <div className={`text-3xl font-bold ${report.analysis.riskAssessment.confidenceScore > 60 ? 'text-red-400' : 'text-green-400'}`}>
                          {report.analysis.riskAssessment.confidenceScore}%
                        </div>
                        <p className="text-xs text-gray-500 mt-1">
                          Format-weighted assessment
                        </p>
                      </div>
                    </div>
                  )}

                  <div className="bg-gray-800/50 rounded-lg p-4">
                    <h3 className="text-lg font-semibold text-white mb-3">Format-Specific Findings</h3>
                    {report.signatureDetection.signatures.length > 0 ? (
                      <div className="grid grid-cols-2 gap-2">
                        {report.signatureDetection.signatures.map((sig, index) => (
                          <div key={index} className="flex items-center gap-3 p-2 bg-gray-900/50 rounded">
                            <span className={`px-2 py-1 rounded text-xs font-mono ${
                              sig.type === 'PDF' ? 'bg-red-500/20 text-red-400' :
                              sig.type === 'ZIP' ? 'bg-green-500/20 text-green-400' :
                              sig.type === 'GZIP' ? 'bg-cyan-500/20 text-cyan-400' :
                              'bg-purple-500/20 text-purple-400'
                            }`}>
                              {sig.type}
                            </span>
                            <span className="text-sm text-gray-300">{sig.description}</span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="text-sm text-gray-500">
                        No format-specific anomalies detected
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}

            {activeTab === 'statistical' && report && report.analysis && (
              <StatisticalAnalysisPanel analysis={report.analysis.statistical} />
            )}

            {activeTab === 'visual' && report && report.analysis && (
              <VisualAnalysisPanel analysis={report.analysis.visual} />
            )}

            {activeTab === 'dct' && report && report.analysis && (
              <DCTAnalysisPanel analysis={report.analysis.dct} />
            )}

            {activeTab === 'extracted' && report && (
              <EnhancedExtractedDataPanel data={report.extractedData} />
            )}

            {activeTab === 'risk' && report && (
              <RiskAssessmentPanel risk={report.analysis?.riskAssessment ?? {
                severity: 'LOW',
                confidenceScore: 0,
                indicators: []
              }} />
            )}

            {activeTab === 'bitplane' && report && (
              <div className="bg-gray-900 rounded-lg border border-gray-800 p-6">
                <h2 className="text-2xl font-bold mb-4">Bit Plane Analysis</h2>
                <div className="text-sm text-gray-500">
                  Bit plane analysis available in the statistical tab
                </div>
              </div>
            )}

            {activeTab === 'report' && report && (
              <div className="bg-gray-900 rounded-lg border border-gray-800 p-6">
                <h2 className="text-2xl font-bold mb-4">Analysis Report</h2>
                <div className="text-sm text-gray-500">
                  Report generation available in export options
                </div>
              </div>
            )}

            {activeTab === 'metadata' && report && (
              <StegoMetadataViewer report={report} />
            )}

            {activeTab === 'evidence' && report && (
              <StegoEvidenceReportGenerator report={report} />
            )}
          </div>
        </div>
      )}

      {/* Empty State */}
      {!report && !isProcessing && (
        <div className="max-w-7xl mx-auto px-6 py-20">
          <div className="text-center">
            <div className="text-6xl mb-4">🔍</div>
            <h2 className="text-2xl font-bold mb-2">Steganography Quick-Check</h2>
            <p className="text-gray-400 mb-6">
              Upload a PNG, BMP, JPEG, or GIF image to perform LSB analysis and metadata extraction
            </p>
            <div className="text-sm text-gray-500">
              Supports PNG, BMP, JPEG, GIF formats
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
