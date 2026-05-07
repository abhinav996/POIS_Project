/**
 * PA#1 Task 4 — Statistical Test Suite (NIST SP 800-22)
 *
 * Three tests:
 *   1. Frequency (Monobit) — approximately equal 0s and 1s
 *   2. Runs — number of runs of consecutive identical bits
 *   3. Serial — frequency of overlapping 2-bit patterns
 *
 * Each test returns { pass, pValue, name, detail }.
 */

/* ── Helpers ───────────────────────────────────────────────── */

/** Normal CDF approximation (Abramowitz & Stegun) */
function normalCDF(x) {
  const a1 = 0.254829592, a2 = -0.284496736, a3 = 1.421413741;
  const a4 = -1.453152027, a5 = 1.061405429, p = 0.3275911;
  const sign = x < 0 ? -1 : 1;
  x = Math.abs(x) / Math.SQRT2;
  const t = 1 / (1 + p * x);
  const y = 1 - ((((a5 * t + a4) * t + a3) * t + a2) * t + a1) * t * Math.exp(-x * x);
  return 0.5 * (1 + sign * y);
}

/** erfc approximation */
function erfc(x) {
  return 1 - normalCDF(x * Math.SQRT2) * 2 + 1;
  // More accurate:
}

function erfcAccurate(x) {
  // Use complementary error function via normalCDF
  if (x >= 0) return 2 * (1 - normalCDF(x * Math.SQRT2));
  return 2 * normalCDF(-x * Math.SQRT2);
}

/** Convert Uint8Array to bit array */
function bytesToBits(bytes) {
  const bits = [];
  for (let i = 0; i < bytes.length; i++) {
    for (let b = 7; b >= 0; b--) {
      bits.push((bytes[i] >> b) & 1);
    }
  }
  return bits;
}

/** Incomplete gamma function (upper) — chi-squared p-value */
function gammainc(a, x) {
  // Regularized upper incomplete gamma function P(a, x) approximation
  // Using series expansion for the regularized lower gamma
  if (x < 0) return 1;
  if (x === 0) return 1;

  let sum = 0;
  let term = 1 / a;
  sum = term;
  for (let n = 1; n < 200; n++) {
    term *= x / (a + n);
    sum += term;
    if (Math.abs(term) < 1e-12) break;
  }
  const lowerGamma = Math.exp(-x + a * Math.log(x) - lnGamma(a)) * sum;
  return Math.max(0, Math.min(1, 1 - lowerGamma));
}

function lnGamma(z) {
  // Lanczos approximation
  const g = 7;
  const c = [
    0.99999999999980993, 676.5203681218851, -1259.1392167224028,
    771.32342877765313, -176.61502916214059, 12.507343278686905,
    -0.13857109526572012, 9.9843695780195716e-6, 1.5056327351493116e-7,
  ];
  if (z < 0.5) return Math.log(Math.PI / Math.sin(Math.PI * z)) - lnGamma(1 - z);
  z -= 1;
  let x = c[0];
  for (let i = 1; i < g + 2; i++) x += c[i] / (z + i);
  const t = z + g + 0.5;
  return 0.5 * Math.log(2 * Math.PI) + (z + 0.5) * Math.log(t) - t + Math.log(x);
}


/* ═══ Test 1: Frequency (Monobit) ══════════════════════════ */

/**
 * NIST Frequency Test: checks if the proportion of 1s and 0s is approximately equal.
 * @param {Uint8Array} data
 * @returns {{ pass: boolean, pValue: number, name: string, detail: string, ones: number, zeros: number, ratio: number }}
 */
export function frequencyTest(data) {
  const bits = bytesToBits(data);
  const n = bits.length;
  if (n === 0) return { pass: false, pValue: 0, name: 'Frequency', detail: 'No data' };

  // S_n = sum of (2*bit - 1)
  let sn = 0;
  let ones = 0;
  for (let i = 0; i < n; i++) {
    sn += (2 * bits[i] - 1);
    if (bits[i] === 1) ones++;
  }

  const sobs = Math.abs(sn) / Math.sqrt(n);
  const pValue = erfcAccurate(sobs / Math.SQRT2);
  const ratio = ones / n;

  return {
    pass: pValue >= 0.01,
    pValue: Math.round(pValue * 10000) / 10000,
    name: 'Frequency (Monobit)',
    detail: `S_n = ${sn}, S_obs = ${sobs.toFixed(4)}, ones ratio = ${(ratio * 100).toFixed(1)}%`,
    ones,
    zeros: n - ones,
    ratio,
    totalBits: n,
  };
}


/* ═══ Test 2: Runs ═════════════════════════════════════════ */

/**
 * NIST Runs Test: checks the total number of runs (sequences of identical bits).
 * @param {Uint8Array} data
 * @returns {{ pass: boolean, pValue: number, name: string, detail: string }}
 */
export function runsTest(data) {
  const bits = bytesToBits(data);
  const n = bits.length;
  if (n < 10) return { pass: false, pValue: 0, name: 'Runs', detail: 'Insufficient data' };

  // Pre-test: frequency check
  let ones = 0;
  for (let i = 0; i < n; i++) if (bits[i] === 1) ones++;
  const pi = ones / n;

  // If frequency test fails badly, skip runs test
  if (Math.abs(pi - 0.5) >= 2 / Math.sqrt(n)) {
    return { pass: false, pValue: 0, name: 'Runs', detail: `Pre-test failed: π = ${pi.toFixed(4)}` };
  }

  // Count runs
  let runs = 1;
  for (let i = 1; i < n; i++) {
    if (bits[i] !== bits[i - 1]) runs++;
  }

  const num = Math.abs(runs - 2 * n * pi * (1 - pi));
  const den = 2 * Math.sqrt(2 * n) * pi * (1 - pi);
  const pValue = erfcAccurate(num / den);

  return {
    pass: pValue >= 0.01,
    pValue: Math.round(pValue * 10000) / 10000,
    name: 'Runs',
    detail: `Runs = ${runs}, expected ≈ ${Math.round(2 * n * pi * (1 - pi))}, π = ${pi.toFixed(4)}`,
    runs,
  };
}


/* ═══ Test 3: Serial ═══════════════════════════════════════ */

/**
 * NIST Serial Test: frequency of overlapping m-bit patterns.
 * Uses m = 2 (4 possible patterns: 00, 01, 10, 11).
 * @param {Uint8Array} data
 * @returns {{ pass: boolean, pValue: number, name: string, detail: string }}
 */
export function serialTest(data) {
  const bits = bytesToBits(data);
  const n = bits.length;
  const m = 2;

  if (n < 20) return { pass: false, pValue: 0, name: 'Serial', detail: 'Insufficient data' };

  // Count overlapping m-bit patterns (with wrap-around)
  const counts = {};
  const countsSingle = {};

  for (let i = 0; i < n; i++) {
    // m-bit pattern
    let pattern = '';
    for (let j = 0; j < m; j++) pattern += bits[(i + j) % n];
    counts[pattern] = (counts[pattern] || 0) + 1;

    // (m-1)-bit pattern
    const single = String(bits[i]);
    countsSingle[single] = (countsSingle[single] || 0) + 1;
  }

  // Compute ψ² statistics
  let psiSqM = 0;
  const nPatterns = 1 << m;
  for (let p = 0; p < nPatterns; p++) {
    const key = p.toString(2).padStart(m, '0');
    const count = counts[key] || 0;
    psiSqM += count * count;
  }
  psiSqM = (psiSqM * nPatterns / n) - n;

  let psiSqM1 = 0;
  for (let p = 0; p < 2; p++) {
    const key = String(p);
    const count = countsSingle[key] || 0;
    psiSqM1 += count * count;
  }
  psiSqM1 = (psiSqM1 * 2 / n) - n;

  const delPsi = psiSqM - psiSqM1;

  // P-value using chi-squared with df = 2^(m-1) = 2
  const pValue = gammainc(1, delPsi / 2); // df/2 = 1

  return {
    pass: pValue >= 0.01,
    pValue: Math.round(pValue * 10000) / 10000,
    name: 'Serial (m=2)',
    detail: `ψ²_m = ${psiSqM.toFixed(2)}, ψ²_{m-1} = ${psiSqM1.toFixed(2)}, ∇ψ² = ${delPsi.toFixed(2)}, patterns: ${JSON.stringify(counts)}`,
    counts,
  };
}


/* ═══ Run All Tests ════════════════════════════════════════ */

/**
 * Run all three statistical tests on the given data.
 * @param {Uint8Array} data
 * @returns {Array<{ pass, pValue, name, detail }>}
 */
export function runAllTests(data) {
  return [
    frequencyTest(data),
    runsTest(data),
    serialTest(data),
  ];
}
