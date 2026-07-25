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

export function computePixelStats(pixels: Uint8ClampedArray): PixelStats {
  const totalPixels = pixels.length / 4;
  let sumR = 0, sumG = 0, sumB = 0, sumA = 0;
  let minR = 255, minG = 255, minB = 255;
  let maxR = 0, maxG = 0, maxB = 0;

  const rValues: number[] = [];
  const gValues: number[] = [];
  const bValues: number[] = [];

  for (let i = 0; i < pixels.length; i += 4) {
    const r = pixels[i];
    const g = pixels[i + 1];
    const b = pixels[i + 2];
    const a = pixels[i + 3];

    sumR += r;
    sumG += g;
    sumB += b;
    sumA += a;

    minR = Math.min(minR, r);
    minG = Math.min(minG, g);
    minB = Math.min(minB, b);
    maxR = Math.max(maxR, r);
    maxG = Math.max(maxG, g);
    maxB = Math.max(maxB, b);

    rValues.push(r);
    gValues.push(g);
    bValues.push(b);
  }

  return {
    averageR: sumR / totalPixels,
    averageG: sumG / totalPixels,
    averageB: sumB / totalPixels,
    averageA: sumA / totalPixels,
    minR,
    minG,
    minB,
    maxR,
    maxG,
    maxB,
    totalPixels,
    channelDistribution: { r: rValues, g: gValues, b: bValues },
  };
}

export function computeStandardDeviation(values: number[]): number {
  const mean = values.reduce((a, b) => a + b, 0) / values.length;
  const squareDiffs = values.map(v => Math.pow(v - mean, 2));
  return Math.sqrt(squareDiffs.reduce((a, b) => a + b, 0) / values.length);
}
