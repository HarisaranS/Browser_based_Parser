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

export interface HashResult {
  sha256: string;
  sha1: string;
}

export interface PixelStats {
  averageR: number;
  averageG: number;
  averageB: number;
  averageA: number;
  minR: number;
  minG: number;
  minB: number;
  maxR: number;
  maxG: number;
  maxB: number;
  totalPixels: number;
  channelDistribution: {
    r: number[];
    g: number[];
    b: number[];
  };
}

export interface LSBResult {
  channel: 'R' | 'G' | 'B';
  zeroCount: number;
  oneCount: number;
  zeroPercent: number;
  onePercent: number;
  expectedRatio: number;
  deviation: number;
}

export interface BitPlaneData {
  channel: 'R' | 'G' | 'B' | 'combined';
  bitIndex: number;
  dataUrl: string;
}

export interface HistogramData {
  channel: 'R' | 'G' | 'B' | 'luminance' | 'combined';
  values: number[];
  bins: number[];
}

export interface EntropyResult {
  overall: number;
  r: number;
  g: number;
  b: number;
  interpretation: 'Low' | 'Medium' | 'High';
}

export interface ChiSquareResult {
  observed: number;
  expected: number;
  chiSquare: number;
  probability: number;
  interpretation: 'Low' | 'Moderate' | 'High';
}

export interface SuspicionScore {
  score: number;
  category: 'Low' | 'Medium' | 'High';
  metadataAnomalies: number;
  entropy: number;
  lsbBalance: number;
  chiSquare: number;
  rsAnalysis: number;
  pixelAnomalies: number;
}

export interface ForensicObservation {
  severity: 'info' | 'warning' | 'critical';
  message: string;
  recommendation?: string;
}

export interface ExtractedData {
  text: string;
  hex: string;
  bytes: Uint8Array;
  byteLength: number;
  confidence: 'high' | 'medium' | 'low';
  channels: ('R' | 'G' | 'B' | 'A')[];
  signatures: Array<{ offset: number; type: string; description: string; confidence: number }>;
  isBinary: boolean;
  candidates: Array<{
    bytes: Uint8Array;
    channels: string;
    entropy: number;
    signatureCount: number;
    printableRatio: number;
    score: number;
  }>;
}

export interface RSResult {
  embeddingRate: number;
  regularGroups: number;
  singularGroups: number;
  unusableGroups: number;
  estimatedCapacity: number;
  interpretation: 'Low' | 'Medium' | 'High';
}

export interface StegoReport {
  id: string;
  timestamp: string;
  fileName: string;
  fileInfo: FileInfo;
  metadata: ExifMetadata | null;
  hashes: HashResult;
  pixelStats: PixelStats;
  lsbAnalysis: LSBResult[];
  bitPlanes: BitPlaneData[];
  histograms: HistogramData[];
  entropy: EntropyResult;
  chiSquare: ChiSquareResult;
  rsAnalysis: RSResult;
  suspicionScore: SuspicionScore;
  observations: ForensicObservation[];
  imageDataUrl: string;
  extractedData: ExtractedData | null;
  analystNotes: string;
}

export interface AnalysisProgress {
  stage: string;
  progress: number;
  message: string;
}
