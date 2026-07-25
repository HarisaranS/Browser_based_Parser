export function computeEntropy(values: number[]): number {
  const counts = new Map<number, number>();
  for (const v of values) {
    counts.set(v, (counts.get(v) ?? 0) + 1);
  }
  const len = values.length;
  if (len === 0) return 0;
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / len;
    if (p > 0) {
      entropy -= p * Math.log2(p);
    }
  }
  return entropy;
}

export function interpretEntropy(entropy: number): 'Low' | 'Medium' | 'High' {
  if (entropy < 6) return 'Low';
  if (entropy < 7.5) return 'Medium';
  return 'High';
}
