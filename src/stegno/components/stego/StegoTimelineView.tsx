import type { StegoReport } from './type-defs';

interface StegoTimelineViewProps {
  report: StegoReport;
}

export default function StegoTimelineView({ report }: StegoTimelineViewProps) {
  const getEvents = () => {
    const isImage = report.fileCategory === 'image';
    if (isImage) {
      return [
        { label: 'File uploaded', time: 'Start' },
        { label: 'Image loaded into canvas', time: '~10ms' },
        { label: 'LSB channel analysis completed', time: '~25ms' },
        { label: 'Signature scanning done', time: '~5ms' },
        { label: 'Full analysis report generated', time: `${report.processingTime.toFixed(2)}ms` },
      ];
    }
    const category = report.fileCategory;
    const timeTotal = `${report.processingTime.toFixed(2)}ms`;
    
    return [
      { label: `File uploaded: ${report.fileName}`, time: 'Start' },
      { label: `Structure and MIME category detected (${category})`, time: '~5ms' },
      { label: `Entropy & Hashes calculated`, time: '~15ms' },
      { label: `${category.toUpperCase()} deep-dive forensics completed`, time: '~35ms' },
      { label: `Malicious signature detection completed`, time: '~10ms' },
      { label: `Report compiled successfully`, time: timeTotal },
    ];
  };

  const events = getEvents();

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-gray-800 bg-gray-900 p-6">
        <h2 className="text-2xl font-bold mb-4">Analysis Timeline</h2>
        <div className="relative space-y-3 pl-6">
          <div className="absolute left-2 top-0 h-full w-px bg-gray-700" />
          {events.map((evt, idx) => (
            <div key={idx} className="relative">
              <div className="absolute -left-4 top-1 flex h-3 w-3 items-center justify-center rounded-full border-2 border-blue-400 bg-gray-900" />
              <div className="rounded-lg border border-gray-800 bg-gray-800/50 p-3">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-white">{evt.label}</span>
                  <span className="text-xs text-gray-400">{evt.time}</span>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
