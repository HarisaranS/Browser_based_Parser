import { parseArtifact } from '../parsers';
import { applyMitreHeuristics } from '../utils/forensicUtils';
import type { ArtifactType, ForensicFinding } from '../types';

self.onmessage = async (e: MessageEvent<{ buffer: ArrayBuffer; fileType: ArtifactType; fileName: string }>) => {
  const { buffer, fileType, fileName } = e.data;
  try {
    const findings = await parseArtifact(buffer, fileType, fileName);
    const tagged = applyMitreHeuristics(findings);
    self.postMessage({ ok: true, findings: tagged } as const);
  } catch (err) {
    self.postMessage({ ok: false, error: err instanceof Error ? err.message : 'Unknown error' } as const);
  }
};
