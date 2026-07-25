export interface RSResult {
  embeddingRate: number;
  regularGroups: number;
  singularGroups: number;
  unusableGroups: number;
  estimatedCapacity: number;
  interpretation: 'Low' | 'Medium' | 'High';
}

export function computeRSAnalysis(pixels: Uint8ClampedArray, _width: number, _height: number): RSResult {
  const groupSize = 4;
  const totalGroups = Math.floor(pixels.length / 4 / groupSize);
  
  if (totalGroups === 0) {
    return {
      embeddingRate: 0,
      regularGroups: 0,
      singularGroups: 0,
      unusableGroups: 0,
      estimatedCapacity: 0,
      interpretation: 'Low',
    };
  }

  let regularGroups = 0;
  let singularGroups = 0;
  let unusableGroups = 0;

  const getLuminance = (i: number): number => {
    const r = pixels[i];
    const g = pixels[i + 1];
    const b = pixels[i + 2];
    return 0.299 * r + 0.587 * g + 0.114 * b;
  };

  const discriminant = (group: number[]): number => {
    let sum = 0;
    for (let i = 1; i < group.length; i++) {
      sum += Math.abs(group[i] - group[i - 1]);
    }
    return sum;
  };

  const flipLSB = (value: number): number => {
    return value ^ 1;
  };

  const processGroup = (groupStart: number): 'regular' | 'singular' | 'unusable' => {
    const group: number[] = [];
    for (let i = 0; i < groupSize; i++) {
      const pixelIndex = groupStart + i * 4;
      if (pixelIndex + 2 < pixels.length) {
        group.push(getLuminance(pixelIndex));
      }
    }

    if (group.length < 2) {
      return 'unusable';
    }

    const d0 = discriminant(group);
    const flippedGroup = group.map(v => flipLSB(Math.round(v)));
    const d1 = discriminant(flippedGroup);

    if (d1 > d0) return 'regular';
    if (d1 < d0) return 'singular';
    return 'unusable';
  };

  const step = groupSize * 4;
  for (let i = 0; i < pixels.length - step; i += step) {
    const result = processGroup(i);
    if (result === 'regular') regularGroups++;
    else if (result === 'singular') singularGroups++;
    else unusableGroups++;
  }

  const processedGroups = regularGroups + singularGroups;
  let embeddingRate = 0;
  if (processedGroups > 0) {
    const imbalance = Math.abs(regularGroups - singularGroups) / processedGroups;
    embeddingRate = Math.min(1, imbalance * 2);
  }

  const estimatedCapacity = Math.floor(embeddingRate * totalGroups * 0.5);

  let interpretation: 'Low' | 'Medium' | 'High' = 'Low';
  if (embeddingRate > 0.5) interpretation = 'High';
  else if (embeddingRate > 0.2) interpretation = 'Medium';

  return {
    embeddingRate: Math.round(embeddingRate * 1000) / 1000,
    regularGroups,
    singularGroups,
    unusableGroups,
    estimatedCapacity,
    interpretation,
  };
}
