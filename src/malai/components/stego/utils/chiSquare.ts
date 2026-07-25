export function computeChiSquare(observed: number[], expected: number[]): { chiSquare: number; probability: number } {
  let chiSquare = 0;
  for (let i = 0; i < observed.length; i++) {
    const diff = observed[i] - expected[i];
    if (expected[i] > 0) {
      chiSquare += (diff * diff) / expected[i];
    }
  }
  const df = observed.length - 1;
  const probability = 1 - incompleteGamma(df / 2, chiSquare / 2);
  return { chiSquare, probability };
}

function incompleteGamma(a: number, x: number): number {
  if (x < 0 || a <= 0) return 0;
  if (x < a + 1) {
    let sum = 1 / a;
    let term = 1 / a;
    for (let n = 1; n <= 100; n++) {
      term *= x / (a + n);
      sum += term;
      if (term < 1e-10) break;
    }
    return sum * Math.exp(-x + a * Math.log(x) - logGamma(a));
  } else {
    let b = x + 1 - a;
    let c = 1e30;
    let d = 1 / b;
    let delta = 1;
    for (let n = 1; n <= 100; n++) {
      const an = -n * (n - a);
      b += 2;
      d = an * d + b;
      if (Math.abs(d) < 1e-30) d = 1e-30;
      c = b + an / c;
      if (Math.abs(c) < 1e-30) c = 1e-30;
      d = 1 / d;
      delta = c * d;
      if (Math.abs(delta - 1) < 1e-10) break;
    }
    return 1 - Math.exp(-x + a * Math.log(x) - logGamma(a)) * delta;
  }
}

function logGamma(x: number): number {
  const cof = [
    76.18009172947146, -86.50532032941677, 24.01409824083091,
    -1.231739572450155, 0.1208650973866179e-2, -0.5395239384953e-5,
  ];
  let y = x;
  let tmp = x + 5.5;
  tmp -= (x + 0.5) * Math.log(tmp);
  let ser = 1.000000000190015;
  for (let j = 0; j < cof.length; j++) {
    y += 1;
    ser += cof[j] / y;
  }
  return -tmp + Math.log(2.5066282746310005 * ser / x);
}

export function interpretChiSquare(probability: number): 'Low' | 'Moderate' | 'High' {
  if (probability < 0.05) return 'Low';
  if (probability < 0.3) return 'Moderate';
  return 'High';
}
