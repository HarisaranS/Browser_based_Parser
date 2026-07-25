import { useState, useCallback } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import StegoUpload from './StegoUpload';
import MetadataPanel from './MetadataPanel';
import HashPanel from './HashPanel';
import LSBAnalysis from './LSBAnalysis';
import RSAnalysis from './RSAnalysis';
import BitPlaneViewer from './BitPlaneViewer';
import Histogram from './Histogram';
import StatisticsPanel from './StatisticsPanel';
import SuspicionGauge from './SuspicionGauge';
import ForensicReport from './ForensicReport';
import ExtractedDataPanel from './ExtractedDataPanel';
import ProgressOverlay from './ProgressOverlay';
import { useImageLoader } from './hooks/useImageLoader';
import { useMetadata } from './hooks/useMetadata';
import { useStegoAnalysis } from './hooks/useStegoAnalysis';
import type { StegoReport } from './types/StegoReport';

type Tab = 'overview' | 'metadata' | 'lsb' | 'rs' | 'extracted' | 'bitplane' | 'histogram' | 'statistics' | 'report';

export default function SteganographyQuickCheck() {
  const [_file, setFile] = useState<File | null>(null);
  const [imageUrl, setImageUrl] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<Tab>('overview');
  const [report, setReport] = useState<StegoReport | null>(null);

  const { loadImage, reset: resetImage, ...imageState } = useImageLoader();
  const { extract, ...metadataState } = useMetadata();
  const { progress, error, setError, analyze, reset: resetAnalysis } = useStegoAnalysis();

  const handleImageLoad = useCallback(
    async (newFile: File, url: string) => {
      setFile(newFile);
      setImageUrl(url);
      setReport(null);
      setActiveTab('overview');

      try {
        await loadImage(newFile);
        await extract(newFile);
        
        // Use a small delay to ensure React state has updated
        // This prevents using stale pixel data
        await new Promise(resolve => setTimeout(resolve, 0));
        
        if (imageState.pixels && imageState.image) {
          const result = await analyze(newFile, imageState.pixels, imageState.image.width, imageState.image.height);
          const reportData: StegoReport = {
            id: `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`,
            timestamp: new Date().toISOString(),
            fileName: newFile.name,
            fileInfo: metadataState.fileInfo!,
            metadata: metadataState.metadata,
            hashes: result.hashes,
            pixelStats: result.pixelStats,
            lsbAnalysis: result.lsbAnalysis,
            bitPlanes: result.bitPlanes,
            histograms: result.histograms,
            entropy: result.entropy,
            chiSquare: result.chiSquare,
            rsAnalysis: result.rsAnalysis,
            suspicionScore: result.suspicionScore,
            observations: result.observations,
            imageDataUrl: url,
            extractedData: result.extractedData,
            analystNotes: '',
          };
          setReport(reportData);
        }
      } catch (err) {
        // Filter out browser extension errors
        const errorMessage = err instanceof Error ? err.message : String(err);
        if (!errorMessage.includes('Could not establish connection') && 
            !errorMessage.includes('Receiving end does not exist')) {
          console.error('Analysis failed:', err);
          setError(errorMessage);
        }
      }
    },
    [loadImage, extract, analyze, imageState.pixels, imageState.image, metadataState.fileInfo, metadataState.metadata],
  );

  const handleClear = useCallback(() => {
    if (imageUrl) URL.revokeObjectURL(imageUrl);
    setFile(null);
    setImageUrl(null);
    setReport(null);
    setActiveTab('overview');
    resetImage();
    resetAnalysis();
    metadataState.reset();
  }, [imageUrl, resetImage, resetAnalysis, metadataState.reset]);

  const downloadExtractedBinary = useCallback(() => {
    if (!report?.extractedData) return;
    
    const hex = report.extractedData.hex;
    if (!hex || hex.length === 0) return;
    
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
      bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
    }
    
    const blob = new Blob([bytes], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `extracted-lsb-${report.fileName || 'data'}.bin`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }, [report]);

  const tabs: Array<{ id: Tab; label: string }> = [
    { id: 'overview', label: 'Overview' },
    { id: 'metadata', label: 'Metadata' },
    { id: 'lsb', label: 'LSB Analysis' },
    { id: 'rs', label: 'RS Analysis' },
    { id: 'extracted', label: 'Extracted Data' },
    { id: 'bitplane', label: 'Bit Plane' },
    { id: 'histogram', label: 'Histogram' },
    { id: 'statistics', label: 'Statistics' },
    { id: 'report', label: 'Report' },
  ];

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-edge bg-panel p-4">
        <h2 className="text-lg font-bold text-slate-100">Steganography Quick Check</h2>
        <p className="mt-1 text-xs text-slate-500">
          Browser-based forensic screening tool for detecting potential hidden data in image files.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="lg:col-span-2">
          <StegoUpload onImageLoad={handleImageLoad} onError={(msg) => console.error(msg)} />
        </div>
        <div className="lg:col-span-1">
          {report && <SuspicionGauge score={report.suspicionScore} />}
        </div>
      </div>

      {error && (
        <div className="flex items-start gap-2 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span className="flex-1">{error}</span>
        </div>
      )}

      {progress.progress > 0 && progress.progress < 100 && (
        <ProgressOverlay {...progress} />
      )}

      {report && (
        <>
          <div className="flex flex-wrap gap-1 border-b border-edge">
            {tabs.map((tab) => (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`rounded-t-lg px-4 py-2 text-xs font-medium transition-colors ${
                  activeTab === tab.id
                    ? 'border-b-2 border-accent bg-accent/10 text-accent'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="rounded-lg border border-edge bg-panel p-4">
            {activeTab === 'overview' && (
              <div className="space-y-4">
                <HashPanel hashes={report.hashes} />
                <div className="grid grid-cols-2 gap-3">
                  <div className="rounded bg-ink/50 p-3">
                    <p className="text-[11px] text-slate-500">Filename</p>
                    <p className="truncate font-mono text-sm text-slate-300">{report.fileName}</p>
                  </div>
                  <div className="rounded bg-ink/50 p-3">
                    <p className="text-[11px] text-slate-500">Dimensions</p>
                    <p className="font-mono text-sm text-slate-300">
                      {report.fileInfo.width} x {report.fileInfo.height}
                    </p>
                  </div>
                  <div className="rounded bg-ink/50 p-3">
                    <p className="text-[11px] text-slate-500">File Size</p>
                    <p className="font-mono text-sm text-slate-300">{(report.fileInfo.size / 1024).toFixed(1)} KB</p>
                  </div>
                  <div className="rounded bg-ink/50 p-3">
                    <p className="text-[11px] text-slate-500">Image Type</p>
                    <p className="font-mono text-sm text-slate-300">{report.fileInfo.extension.toUpperCase()}</p>
                  </div>
                  <div className="rounded bg-ink/50 p-3">
                    <p className="text-[11px] text-slate-500">Last Modified</p>
                    <p className="font-mono text-sm text-slate-300">
                      {new Date(report.fileInfo.lastModified).toLocaleDateString()}
                    </p>
                  </div>
                  <div className="rounded bg-ink/50 p-3">
                    <p className="text-[11px] text-slate-500">Megapixels</p>
                    <p className="font-mono text-sm text-slate-300">{report.fileInfo.megapixels} MP</p>
                  </div>
                </div>
              </div>
            )}

            {activeTab === 'metadata' && <MetadataPanel fileInfo={report.fileInfo} exif={report.metadata} />}

            {activeTab === 'lsb' && <LSBAnalysis analysis={report.lsbAnalysis} />}

            {activeTab === 'rs' && <RSAnalysis analysis={report.rsAnalysis} />}

            {activeTab === 'extracted' && report.extractedData && (
              <ExtractedDataPanel 
                data={report.extractedData} 
                onDownloadBinary={downloadExtractedBinary}
              />
            )}

            {activeTab === 'bitplane' && <BitPlaneViewer bitPlanes={report.bitPlanes} />}

            {activeTab === 'histogram' && (
              <Histogram
                histograms={report.histograms}
                width={Math.min(600, report.fileInfo.width)}
                height={200}
              />
            )}

            {activeTab === 'statistics' && (
              <StatisticsPanel stats={report.pixelStats} entropy={report.entropy} />
            )}

            {activeTab === 'report' && (
              <ForensicReport
                report={report}
                onNotesChange={(notes) => {
                  setReport(prev => prev ? { ...prev, analystNotes: notes } : null);
                }}
              />
            )}
          </div>

          <div className="flex justify-end">
            <button
              type="button"
              onClick={handleClear}
              className="flex items-center gap-2 rounded border border-edge bg-ink px-4 py-2 text-xs text-slate-400 transition-colors hover:border-accent/60 hover:text-slate-200"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              New Analysis
            </button>
          </div>
        </>
      )}
    </div>
  );
}
