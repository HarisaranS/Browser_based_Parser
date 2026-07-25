import { useState, useCallback } from 'react';
import { extractMetadata, extractBasicInfo } from '../utils/metadata';
import type { ExifMetadata, FileInfo } from '../types/StegoReport';

export function useMetadata() {
  const [metadata, setMetadata] = useState<ExifMetadata | null>(null);
  const [fileInfo, setFileInfo] = useState<FileInfo | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const extract = useCallback(async (file: File) => {
    setLoading(true);
    setError(null);
    try {
      const result = await extractMetadata(file);
      setMetadata(result.exif);
      setFileInfo(result.basic);
    } catch (err) {
      const basic = await extractBasicInfo(file).catch(() => null);
      if (basic) setFileInfo(basic);
      setError(err instanceof Error ? err.message : 'Failed to extract metadata');
    } finally {
      setLoading(false);
    }
  }, []);

  const reset = useCallback(() => {
    setMetadata(null);
    setFileInfo(null);
    setError(null);
  }, []);

  return { metadata, fileInfo, loading, error, extract, reset };
}
