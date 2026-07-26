export type ArtifactType = 'lnk' | 'registry' | 'evtx' | 'prefetch' | 'image' | 'unknown';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Page = 'dashboard' | 'war-room' | 'ingestion' | 'timeline' | 'findings' | 'correlation' | 'workspace' | 'export' | 'stego';

export interface MitreTag {
  code: string;
  name: string;
  confidence: number;
}

export interface ForensicFinding {
  id: string;
  timestamp: string;
  artifactType: ArtifactType;
  sourceFile: string;
  extractedField: string;
  value: string;
  forensicSignificance: string;
  severity: Severity;
  raw?: string;
  notes: string[];
  mitreTags: MitreTag[];
  highlightedEntity: string | null;
}

export interface IngestedFile {
  id: string;
  name: string;
  size: number;
  sha256: string;
  magicBytes: string;
  detectedType: ArtifactType;
  status: 'hashing' | 'parsing' | 'complete' | 'error';
  recordCount: number;
  entropy: number;
  ingestedAt: string;
  errorMessage?: string;
}

export interface CaseMetadata {
  caseId: string;
  caseName: string;
  examinerName: string;
  description: string;
  createdAt: string;
  updatedAt: string;
}

export interface EntityInstance {
  entityId: string;
  entityType: 'hostname' | 'ip' | 'process' | 'filepath' | 'user' | 'hash';
  value: string;
  findingIds: string[];
}

export interface LNKData {
  targetType: string;
  targetPath: string;
  macAddress: string;
  machineId: string;
  volumeSerialNumber: string;
  volumeType: string;
  creationTime: string;
  modificationTime: string;
  accessTime: string;
  fileSize: number;
  iconIndex: number;
  hotKey: string;
  commandLineArguments: string;
  workingDirectory: string;
  volumeLabel: string;
}

export interface RegistryKey {
  path: string;
  lastWriteTimestamp: string;
  className: string;
  subKeyCount: number;
  values: RegistryValue[];
}

export interface RegistryValue {
  name: string;
  type: string;
  data: string;
  size: number;
}

export interface RegistryData {
  hiveName: string;
  keys: RegistryKey[];
}

export interface EVTXRecord {
  eventId: number;
  timestamp: string;
  providerName: string;
  channel: string;
  computer: string;
  eventRecordId: number;
  level: string;
  eventData: Record<string, string>;
  message: string;
}

export interface EVTXData {
  records: EVTXRecord[];
}

export interface PrefetchData {
  executableName: string;
  runCount: number;
  lastRunTime: string;
  fileSize: number;
  creationTime: string;
  mftSerialNumber: number;
  mftFileReference: number;
  referencedFiles: string[];
  volumeInformation: { serialNumber: string; path: string }[];
  runTimestamps: string[];
  prefetchHash: string;
}

export interface ForensicNote {
  id: string;
  findingId?: string;
  content: string;
  mitreTag: string;
  analyst: string;
  timestamp: string;
  severity: Severity;
}

export interface TimelineEvent {
  id: string;
  timestamp: string;
  type: ArtifactType;
  title: string;
  description: string;
  findingIds: string[];
  severity: Severity;
}

export interface MITRETechnique {
  id: string;
  name: string;
  tactic: string;
  description: string;
}

export interface ImageMetadata {
  width: number;
  height: number;
  colorDepth: number;
  hasAlpha: boolean;
  format: string;
  mimeType: string;
  fileSize: number;
  exif: Record<string, string>;
  iccProfile: boolean;
  comments: string[];
  xmpData: string | null;
}

export interface LSBAnalysis {
  channelName: string;
  entropy: number;
  entropyRating: 'low' | 'medium' | 'high' | 'very-high';
  zeroCount: number;
  oneCount: number;
  totalBits: number;
  chiSquared: number;
  chiSquaredVerdict: 'clean' | 'suspicious' | 'likely-stego';
  lsbFrequencyRatio: number;
}

export interface StegoIndicator {
  name: string;
  severity: Severity;
  description: string;
  detected: boolean;
}

export interface StegoAnalysis {
  metadata: ImageMetadata;
  lsbAnalysis: LSBAnalysis[];
  indicators: StegoIndicator[];
  overallRisk: 'clean' | 'low' | 'medium' | 'high' | 'critical';
  overallConfidence: number;
  summary: string;
  appendedDataSize: number;
  suspiciousEntropyChannels: number;
}
