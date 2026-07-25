export interface StegoReport {
  fileName: string;
  fileSize: number;
  fileType: string;
  fileCategory: string;
  dimensions?: {
    width: number;
    height: number;
    aspectRatio: number;
  };
  totalPixels?: number;
  analysis?: ExtendedAnalysis;
  lsbAnalysis?: LsbAnalysis;
  extractedData: ExtractedData;
  rsAnalysis?: RSAnalysis;
  bitPlanes?: BitPlaneData[];
  histograms?: Histogram[];
  pixelStats?: PixelStatistics;
  entropy?: number;
  analystNotes?: string;
  processingTime: number;
  signatureDetection: {
    detected: boolean;
    signatures: StegoSignature[];
  };
}

export interface LsbAnalysis {
  channel: 'r' | 'g' | 'b' | 'a';
  zeroPercent: number;
  onePercent: number;
  deviation: number;
  confidence: number;
  dataBits: number;
  hidingCapacity: number;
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

export interface RSAnalysis {
  rValue: number;
  sValue: number;
  pValue: number;
  stegoRatio: number;
  detectionThreshold: number;
  stegoDetected: boolean;
}

export interface BitPlaneData {
  bitPlane: number;
  filledPixels: number;
  emptyPixels: number;
  filledPercent: number;
  entropy: number;
}

export interface Histogram {
  channel: 'r' | 'g' | 'b' | 'gray';
  data: number[];
  peak: number;
  mean: number;
  stdDev: number;
  entropy: number;
}

export interface PixelStatistics {
  min: number;
  max: number;
  mean: number;
  median: number;
  mode: number;
  stdDev: number;
  skewness: number;
  kurtosis: number;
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

export interface EmbeddedSignature {
  type: 'PE' | 'ELF' | 'MACHO' | 'ZIP' | 'GZIP' | 'PDF' | '7Z' | 'TAR' | 'XZ' | 'BZ2' | 'JAR' | 'WAR' | 'EXE' | 'DLL' | 'SO' | 'DYLIB';
  offset: number;
  description: string;
  confidence: number;
  length?: number;
}

export interface StegoSignature {
  type: string;
  offset: number;
  description: string;
  confidence: number;
  length?: number;
}

export interface ExtendedAnalysis {
  statistical: StatisticalAnalysis;
  visual: VisualAnalysis;
  dct: DCTAnalysis;
  riskAssessment: RiskAssessment;
  timestamp: number;
  imageInfo: ImageInfo;
}

export interface StatisticalAnalysis {
  chiSquare: number;
  entropy: number;
  noiseLevel: number;
  dataHidingIndex: number;
  bitPlaneDistribution: BitPlaneDistribution;
  channelDifferences: ChannelDifferences;
  rgbCorrelation: number;
  brightnessDistribution: BrightnessDistribution;
  frequencyAnalysis: FrequencyAnalysis;
}

export interface BitPlaneDistribution {
  bit0: number;
  bit1: number;
  bit2: number;
  bit3: number;
  bit4: number;
  bit5: number;
  bit6: number;
  bit7: number;
}

export interface ChannelDifferences {
  r: number;
  g: number;
  b: number;
  a: number;
}

export interface BrightnessDistribution {
  min: number;
  max: number;
  mean: number;
  median: number;
  mode: number;
  stdDev: number;
}

export interface FrequencyAnalysis {
  histogram: number[];
  peakFrequency: number;
  entropyPerChannel: ChannelEntropy;
}

export interface ChannelEntropy {
  r: number;
  g: number;
  b: number;
}

export interface VisualAnalysis {
  pixelDiffRate: number;
  structuralSimilarity: number;
  colorDifference: number;
  edgeDetection: EdgeDetection;
  artifactRegions: ArtifactRegions;
}

export interface EdgeDetection {
  horizontal: number;
  vertical: number;
  diagonal: number;
  total: number;
}

export interface ArtifactRegions {
  highNoiseAreas: number;
  consistentRegions: number;
  suspiciousRegions: number;
}

export interface DCTAnalysis {
  frequencyEnergy: FrequencyEnergy;
  spectralIrregularities: number[];
  compressionArtifacts: number;
  textureMetrics: TextureMetrics;
}

export interface FrequencyEnergy {
  low: number;
  mid: number;
  high: number;
}

export interface TextureMetrics {
  coarseness: number;
  regularity: number;
  directionality: number;
}

export interface RiskAssessment {
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  indicators: string[];
  confidenceScore: number;
}

export interface ImageInfo {
  dimensions: number[];
  fileFormat: string;
  colorDepth: number;
  bitDepth: number;
  totalPixels: number;
  fileSize?: number;
}

export interface AnalysisOptions {
  chunkSize?: number;
  parallelProcessing?: boolean;
  advancedMode?: boolean;
  sensitivityLevel?: 'LOW' | 'MEDIUM' | 'HIGH';
  enableDCT?: boolean;
  enableVisualAnalysis?: boolean;
  enableStatisticalAnalysis?: boolean;
}

export interface LsbAnalysisResult {
  channels: Array<{
    channel: string;
    zeroPercent: number;
    onePercent: number;
    deviation: number;
    confidence: number;
  }>;
}

export interface ExtendedDataExtraction {
  bytes: number;
  hex: string;
  text: string;
  confidence: string;
  channels: string[];
  signatures: EmbeddedSignature[];
  readableText: string;
}
