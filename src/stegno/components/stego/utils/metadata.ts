export interface ExifMetadata {
  make?: string;
  model?: string;
  lens?: string;
  software?: string;
  dateCreated?: string;
  dateModified?: string;
  orientation?: number;
  colorSpace?: string;
  compression?: string;
  gps?: { latitude: number; longitude: number; altitude?: number };
  author?: string;
  copyright?: string;
  xmp?: Record<string, unknown>;
  iptc?: Record<string, unknown>;
  unknownTags: Array<{ tag: string; value: string }>;
}

export interface FileInfo {
  name: string;
  extension: string;
  size: number;
  lastModified: number;
  mimeType: string;
  width: number;
  height: number;
  megapixels: number;
  aspectRatio: number;
}

export async function extractMetadata(file: File): Promise<{ exif: ExifMetadata | null; basic: FileInfo }> {
  const basic = await extractBasicInfo(file);
  const exif = await extractExifFromFile(file);
  return { exif, basic };
}

export async function extractBasicInfo(file: File): Promise<FileInfo> {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      URL.revokeObjectURL(url);
      const megapixels = (img.width * img.height) / 1_000_000;
      const aspectRatio = img.height > 0 ? img.width / img.height : 0;
      resolve({
        name: file.name,
        extension: file.name.split('.').pop()?.toLowerCase() ?? '',
        size: file.size,
        lastModified: file.lastModified,
        mimeType: file.type,
        width: img.width,
        height: img.height,
        megapixels: Math.round(megapixels * 100) / 100,
        aspectRatio: Math.round(aspectRatio * 100) / 100,
      });
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error('Failed to load image'));
    };
    img.src = url;
  });
}

async function extractExifFromFile(file: File): Promise<ExifMetadata | null> {
  try {
    const buffer = await file.arrayBuffer();
    const view = new Uint8Array(buffer);

    if (view.length < 4 || view[0] !== 0xff || view[1] !== 0xd8) {
      return null;
    }

    let offset = 2;
    while (offset < view.length - 1) {
      if (view[offset] !== 0xff) break;
      const marker = view[offset + 1];
      if (marker === 0xe1) {
        const exifLength = (view[offset + 2] << 8) | view[offset + 3];
        return parseExifSegment(view.slice(offset + 4, offset + 2 + exifLength));
      }
      if (marker === 0xda || marker === 0xd9) break;
      const segmentLength = (view[offset + 2] << 8) | view[offset + 3];
      offset += 2 + segmentLength;
    }

    return null;
  } catch {
    return null;
  }
}

function parseExifSegment(data: Uint8Array): ExifMetadata {
  if (data.length < 6 || data[0] !== 0x45 || data[1] !== 0x78 || data[2] !== 0x69 || data[3] !== 0x66) {
    return { unknownTags: [] };
  }

  const tiffOffset = 6;
  const byteOrder = (data[tiffOffset] << 8) | data[tiffOffset + 1];
  const littleEndian = byteOrder === 0x4949;

  const get16 = (offset: number) => (data[tiffOffset + offset + 1] << 8) | data[tiffOffset + offset];
  const get32 = (offset: number) =>
    littleEndian
      ? (data[tiffOffset + offset + 3] << 24) | (data[tiffOffset + offset + 2] << 16) | (data[tiffOffset + offset + 1] << 8) | data[tiffOffset + offset]
      : (data[tiffOffset + offset] << 24) | (data[tiffOffset + offset + 1] << 16) | (data[tiffOffset + offset + 2] << 8) | data[tiffOffset + offset + 3];

  const ifdOffset = get32(4);
  const numEntries = get16(ifdOffset);

  const result: ExifMetadata = { unknownTags: [] };

  for (let i = 0; i < numEntries; i++) {
    const entryOffset = ifdOffset + 2 + i * 12;
    if (entryOffset + 12 > data.length) break;

    const tag = get16(entryOffset);
    const type = get16(entryOffset + 2);
    const count = get32(entryOffset + 4);
    const valueOffset = count > 4 ? get32(entryOffset + 8) : entryOffset + 8;

    const value = readExifValue(data, tiffOffset, tag, type, count, valueOffset, littleEndian) ?? undefined;

    switch (tag) {
      case 0x010f: if (value) result.make = value; break;
      case 0x0110: if (value) result.model = value; break;
      case 0x0112: if (value) result.orientation = parseInt(value) || undefined; break;
      case 0x0131: if (value) result.software = value; break;
      case 0x013b: if (value) result.author = value; break;
      case 0x8298: if (value) result.copyright = value; break;
      case 0x9003: if (value) result.dateCreated = value; break;
      case 0x9004: if (value) result.dateModified = value; break;
      case 0xa001: if (value) result.colorSpace = value; break;
      default:
        if (value && tag >= 0x8000) {
          result.unknownTags.push({ tag: `0x${tag.toString(16)}`, value });
        }
    }
  }

  void ifdOffset;
  void numEntries;
  void byteOrder;

  return result;
}

function readExifValue(
  data: Uint8Array,
  tiffOffset: number,
  tag: number,
  type: number,
  count: number,
  valueOffset: number,
  littleEndian: boolean
): string | undefined {
  try {
    const readString = (offset: number, len: number) => {
      const bytes = data.slice(offset, offset + len);
      const nullIndex = bytes.indexOf(0);
      const validBytes = nullIndex >= 0 ? bytes.slice(0, nullIndex) : bytes;
      return new TextDecoder('ascii').decode(validBytes).trim();
    };

    void tag;
    void littleEndian;

    if (type === 2) {
      return readString(tiffOffset + valueOffset, count);
    }
    if (type === 3) {
      if (count === 1) return String((data[tiffOffset + valueOffset + 1] << 8) | data[tiffOffset + valueOffset]);
      return readString(tiffOffset + valueOffset, count * 2);
    }
    if (type === 4) {
      if (count === 1) return String((data[tiffOffset + valueOffset + 3] << 24) | (data[tiffOffset + valueOffset + 2] << 16) | (data[tiffOffset + valueOffset + 1] << 8) | data[tiffOffset + valueOffset]);
    }
    if (type === 5) {
      const num = (data[tiffOffset + valueOffset + 3] << 24) | (data[tiffOffset + valueOffset + 2] << 16) | (data[tiffOffset + valueOffset + 1] << 8) | data[tiffOffset + valueOffset];
      const den = (data[tiffOffset + valueOffset + 7] << 24) | (data[tiffOffset + valueOffset + 6] << 16) | (data[tiffOffset + valueOffset + 5] << 8) | data[tiffOffset + valueOffset + 4];
      return den > 0 ? `${num / den}` : undefined;
    }
    if (type === 7) {
      return readString(tiffOffset + valueOffset, count);
    }
  } catch {
    return undefined;
  }
  return undefined;
}
