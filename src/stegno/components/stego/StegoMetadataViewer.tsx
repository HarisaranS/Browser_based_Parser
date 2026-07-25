import type { StegoReport } from './type-defs';

interface StegoMetadataViewerProps {
  report: StegoReport;
}

export default function StegoMetadataViewer({ report }: StegoMetadataViewerProps) {
  const dims = report.dimensions ?? { width: 0, height: 0, aspectRatio: 0 };
  const totalPixels = report.totalPixels ?? 0;

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-gray-800 bg-gray-900 p-6">
        <h2 className="text-2xl font-bold mb-4">Metadata Viewer</h2>
        
        <div className="grid grid-cols-2 gap-4 mb-6">
          <div className="bg-gray-800/50 rounded-lg p-4">
            <label className="text-sm text-gray-400 block mb-1">File Name</label>
            <div className="text-sm font-semibold truncate">{report.fileName}</div>
          </div>
          <div className="bg-gray-800/50 rounded-lg p-4">
            <label className="text-sm text-gray-400 block mb-1">File Size</label>
            <div className="text-sm font-semibold">{(report.fileSize / 1024).toFixed(2)} KB</div>
          </div>
          <div className="bg-gray-800/50 rounded-lg p-4">
            <label className="text-sm text-gray-400 block mb-1">File Type</label>
            <div className="text-sm font-semibold">{report.fileType || 'Unknown'}</div>
          </div>
          <div className="bg-gray-800/50 rounded-lg p-4">
            <label className="text-sm text-gray-400 block mb-1">Format</label>
            <div className="text-sm font-semibold">{report.fileCategory}</div>
          </div>
          <div className="bg-gray-800/50 rounded-lg p-4">
            <label className="text-sm text-gray-400 block mb-1">Dimensions</label>
            <div className="text-sm font-semibold">{dims.width} × {dims.height}</div>
          </div>
          <div className="bg-gray-800/50 rounded-lg p-4">
            <label className="text-sm text-gray-400 block mb-1">Total Pixels</label>
            <div className="text-sm font-semibold">{totalPixels.toLocaleString()}</div>
          </div>
        </div>

        <div className="bg-gray-800/50 rounded-lg p-4">
          <h3 className="text-lg font-semibold text-white mb-3">Extracted Data</h3>
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div>
              <span className="text-gray-400">Confidence:</span>
              <span className="ml-2 text-white">{report.extractedData.confidence}</span>
            </div>
            <div>
              <span className="text-gray-400">Channels:</span>
              <span className="ml-2 text-white">{report.extractedData.channels.join(', ')}</span>
            </div>
            <div>
              <span className="text-gray-400">Hex Length:</span>
              <span className="ml-2 text-white">{report.extractedData.hex.length} chars</span>
            </div>
            <div>
              <span className="text-gray-400">Signatures:</span>
              <span className="ml-2 text-white">{report.extractedData.signatures.length}</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
