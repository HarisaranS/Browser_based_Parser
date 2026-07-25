export function detectArtifactType(bytes: Uint8Array): 'LNK' | 'EVTX' | 'UNKNOWN' {
  if (bytes[0] === 0x4c && bytes[1] === 0x00 && bytes[2] === 0x00 && bytes[3] === 0x00) {
    return 'LNK';
  }
  const evtxMagic = [0x45, 0x6c, 0x66, 0x46, 0x69, 0x6c, 0x65, 0x00]; // "ElfFile\0"
  if (evtxMagic.every((b, i) => bytes[i] === b)) {
    return 'EVTX';
  }
  return 'UNKNOWN';
}
