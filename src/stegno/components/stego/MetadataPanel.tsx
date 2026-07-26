import { FileImage, Calendar, MapPin, Camera } from 'lucide-react';
import type { ExifMetadata, FileInfo } from './types/StegoReport';

interface MetadataPanelProps {
  fileInfo: FileInfo | null;
  exif: ExifMetadata | null;
}

export default function MetadataPanel({ fileInfo, exif }: MetadataPanelProps) {
  if (!fileInfo) {
    return (
      <div className="rounded-lg border border-edge bg-panel p-6 text-center text-sm text-slate-400">
        No file loaded
      </div>
    );
  }

  const hasMetadata = exif && (
    exif.make || exif.model || exif.software || exif.author || exif.copyright ||
    exif.dateCreated || exif.gps || (exif.unknownTags && exif.unknownTags.length > 0)
  );

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-edge bg-panel p-4">
        <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200">
          <FileImage className="h-4 w-4 text-accent" />
          File Information
        </h3>
        <div className="grid grid-cols-2 gap-3 text-xs">
          <InfoRow label="Filename" value={fileInfo.name} mono />
          <InfoRow label="Extension" value={fileInfo.extension.toUpperCase()} mono />
          <InfoRow label="File Size" value={`${(fileInfo.size / 1024).toFixed(1)} KB`} />
          <InfoRow label="MIME Type" value={fileInfo.mimeType || 'Unknown'} mono />
          <InfoRow label="Width" value={`${fileInfo.width} px`} />
          <InfoRow label="Height" value={`${fileInfo.height} px`} />
          <InfoRow label="Megapixels" value={`${fileInfo.megapixels} MP`} />
          <InfoRow label="Aspect Ratio" value={fileInfo.aspectRatio.toFixed(2)} />
          <InfoRow label="Last Modified" value={new Date(fileInfo.lastModified).toLocaleString()} />
        </div>
      </div>

      <div className="rounded-lg border border-edge bg-panel p-4">
        <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200">
          <Camera className="h-4 w-4 text-accent" />
          EXIF / Image Metadata
        </h3>
        {hasMetadata ? (
          <div className="space-y-2 text-xs">
            {exif.make && <InfoRow label="Camera Make" value={exif.make} />}
            {exif.model && <InfoRow label="Camera Model" value={exif.model} />}
            {exif.software && <InfoRow label="Software" value={exif.software} />}
            {exif.author && <InfoRow label="Author" value={exif.author} />}
            {exif.copyright && <InfoRow label="Copyright" value={exif.copyright} />}
            {exif.dateCreated && (
              <InfoRow label="Date Created" value={exif.dateCreated} icon={<Calendar className="h-3 w-3" />} />
            )}
            {exif.dateModified && <InfoRow label="Date Modified" value={exif.dateModified} />}
            {exif.orientation !== undefined && <InfoRow label="Orientation" value={String(exif.orientation)} />}
            {exif.colorSpace && <InfoRow label="Color Space" value={exif.colorSpace} />}
            {exif.compression && <InfoRow label="Compression" value={exif.compression} />}
            {exif.gps && (
              <div className="rounded bg-ink/50 p-2">
                <InfoRow label="GPS Latitude" value={String(exif.gps.latitude)} icon={<MapPin className="h-3 w-3" />} />
                <InfoRow label="GPS Longitude" value={String(exif.gps.longitude)} />
                {exif.gps.altitude !== undefined && (
                  <InfoRow label="GPS Altitude" value={`${exif.gps.altitude} m`} />
                )}
              </div>
            )}
            {(exif.unknownTags?.length ?? 0) > 0 && (
              <div className="mt-2">
                <p className="mb-1 font-medium text-slate-400">Unknown Tags</p>
                <div className="max-h-32 overflow-auto rounded bg-ink/50 p-2">
                  {exif.unknownTags.map((tag: { tag: string; value: string }) => (
                    <div key={tag.tag} className="flex gap-2 font-mono text-[10px]">
                      <span className="text-slate-500">{tag.tag}</span>
                      <span className="text-slate-300">{tag.value}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        ) : (
          <p className="text-xs text-slate-500">No EXIF metadata present</p>
        )}
      </div>
    </div>
  );
}

function InfoRow({
  label,
  value,
  mono,
  icon,
}: {
  label: string;
  value: string;
  mono?: boolean;
  icon?: React.ReactNode;
}) {
  return (
    <div className="flex items-start justify-between gap-2">
      <span className="text-slate-500">{label}</span>
      <span className={`flex items-center gap-1 text-right ${mono ? 'font-mono text-slate-300' : 'text-slate-300'}`}>
        {icon}
        <span className="truncate">{value}</span>
      </span>
    </div>
  );
}
