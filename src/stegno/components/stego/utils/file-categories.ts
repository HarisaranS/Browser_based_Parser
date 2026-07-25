export type FileCategory = 'png' | 'bmp' | 'jpeg' | 'gif';

export interface FileCategoryInfo {
  category: FileCategory;
  label: string;
  icon: string;
  accept: string;
  extensions: string[];
}

export const FILE_CATEGORIES: Record<FileCategory, FileCategoryInfo> = {
  png: {
    category: 'png',
    label: 'PNG',
    icon: '🖼️',
    accept: 'image/png',
    extensions: ['png'],
  },
  bmp: {
    category: 'bmp',
    label: 'BMP',
    icon: '🖼️',
    accept: 'image/bmp',
    extensions: ['bmp'],
  },
  jpeg: {
    category: 'jpeg',
    label: 'JPEG',
    icon: '🖼️',
    accept: 'image/jpeg',
    extensions: ['jpg', 'jpeg'],
  },
  gif: {
    category: 'gif',
    label: 'GIF',
    icon: '🖼️',
    accept: 'image/gif',
    extensions: ['gif'],
  },
};

export function detectFileCategory(file: File): FileCategory {
  const ext = file.name.split('.').pop()?.toLowerCase() ?? '';
  const mime = file.type.toLowerCase();

  if (mime === 'image/png' || ext === 'png') return 'png';
  if (mime === 'image/bmp' || ext === 'bmp') return 'bmp';
  if (mime === 'image/jpeg' || mime === 'image/jpg' || ext === 'jpg' || ext === 'jpeg') return 'jpeg';
  if (mime === 'image/gif' || ext === 'gif') return 'gif';

  return 'png';
}

export function getFileCategoryInfo(file: File): FileCategoryInfo {
  const category = detectFileCategory(file);
  return FILE_CATEGORIES[category];
}
