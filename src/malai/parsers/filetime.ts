export function filetimeToISOString(low: number, high: number): string {
  const filetime = high * 4294967296 + low;
  const ms = filetime / 10000 - 11644473600000;
  return new Date(ms).toISOString();
}
