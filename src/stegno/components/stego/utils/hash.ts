export async function computeHashes(data: ArrayBuffer): Promise<{ sha256: string; sha1: string }> {
  const sha256Buffer = await crypto.subtle.digest('SHA-256', data);
  const sha1Buffer = await crypto.subtle.digest('SHA-1', data);

  const sha256Array = new Uint8Array(sha256Buffer);
  const sha1Array = new Uint8Array(sha1Buffer);

  const toHex = (bytes: Uint8Array) => Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');

  return {
    sha256: toHex(sha256Array),
    sha1: toHex(sha1Array),
  };
}

export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
}

export function generateId(): string {
  return `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
}
