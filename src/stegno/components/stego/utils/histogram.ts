export function computeHistogram(pixels: Uint8ClampedArray): import('../types/StegoReport').HistogramData[] {
  const rHist = new Array(256).fill(0);
  const gHist = new Array(256).fill(0);
  const bHist = new Array(256).fill(0);
  const lHist = new Array(256).fill(0);

  for (let i = 0; i < pixels.length; i += 4) {
    const r = pixels[i];
    const g = pixels[i + 1];
    const b = pixels[i + 2];
    const l = Math.round(0.299 * r + 0.587 * g + 0.114 * b);

    rHist[r]++;
    gHist[g]++;
    bHist[b]++;
    lHist[l]++;
  }

  const bins = Array.from({ length: 256 }, (_, i) => i);

  return [
    { channel: 'R', values: rHist, bins },
    { channel: 'G', values: gHist, bins },
    { channel: 'B', values: bHist, bins },
    { channel: 'luminance', values: lHist, bins },
  ];
}

export function computeCombinedHistogram(histograms: import('../types/StegoReport').HistogramData[]): import('../types/StegoReport').HistogramData {
  const combined = new Array(256).fill(0);
  for (const h of histograms) {
    if (h.channel !== 'luminance') {
      for (let i = 0; i < 256; i++) {
        combined[i] += h.values[i];
      }
    }
  }
  return {
    channel: 'combined',
    values: combined,
    bins: Array.from({ length: 256 }, (_, i) => i),
  };
}
