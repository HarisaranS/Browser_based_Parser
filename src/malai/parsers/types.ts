export interface AttackTechnique {
  id: string;
  name: string;
  tactic: string;
  description: string;
}

export interface Finding {
  id: string;
  artifactType: 'LNK' | 'EVTX' | 'PNG' | 'BMP' | 'JPEG' | 'GIF';
  sourceFile: string;
  timestamp: string; // ISO 8601
  field: string;
  value: string;
  forensicSignificance: string;
  attackTechnique?: string;
  analystNote?: string;
}
