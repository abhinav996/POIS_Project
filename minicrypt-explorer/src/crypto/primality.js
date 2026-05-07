/**
 * PA#13 — Miller-Rabin Primality Testing (Standalone Module)
 *
 * Provides:
 *  - millerRabinVerbose(n, k) — with witness trace for UI
 *  - genPrimeWithStats(bits) — with candidate count + 100-round verification
 *  - carmichaelDemo() — Fermat vs Miller-Rabin on 561
 *  - benchPrimeGen(bits, trials) — performance benchmark
 *
 * Re-exports core functions from rsa.js for backward compatibility.
 */

import { modPowBig, modInverse, extGCD, millerRabin, isPrime, genPrime } from './rsa.js';

export { millerRabin, isPrime, genPrime, modPowBig, modInverse, extGCD };

/* ═══ Random BigInt ════════════════════════════════════════ */

function randomBigInt(lo, hi) {
  const range = hi - lo + 1n;
  const rangeNum = Number(range);
  if (rangeNum <= Number.MAX_SAFE_INTEGER) {
    return lo + BigInt(Math.floor(Math.random() * rangeNum));
  }
  const bits = range.toString(2).length;
  const bytes = Math.ceil(bits / 8);
  let result;
  do {
    let hex = '';
    for (let i = 0; i < bytes; i++) {
      hex += Math.floor(Math.random() * 256).toString(16).padStart(2, '0');
    }
    result = BigInt('0x' + hex) % range;
  } while (result < 0n);
  return lo + result;
}

/* ═══ Verbose Miller-Rabin (with witness trace) ═══════════ */

/**
 * Miller-Rabin with full witness trace for each round.
 * @param {bigint} n
 * @param {number} k — number of rounds
 * @returns {{ result, s, d, rounds: Array<{ a, x, steps, verdict }> }}
 */
export function millerRabinVerbose(n, k = 10) {
  if (n < 2n) return { result: 'COMPOSITE', s: 0n, d: 0n, rounds: [] };
  if (n === 2n || n === 3n) return { result: 'PROBABLY_PRIME', s: 0n, d: n - 1n, rounds: [] };
  if (n % 2n === 0n) return { result: 'COMPOSITE', s: 0n, d: 0n, rounds: [{ a: 2n, verdict: 'EVEN' }] };

  // Write n-1 = 2^s · d with d odd
  let s = 0n;
  let d = n - 1n;
  while (d % 2n === 0n) { d /= 2n; s++; }

  const rounds = [];
  for (let i = 0; i < k; i++) {
    const a = randomBigInt(2n, n - 2n);
    let x = modPowBig(a, d, n);
    const steps = [{ label: `a^d mod n = ${a}^${d} mod ${n}`, value: x.toString() }];

    if (x === 1n || x === n - 1n) {
      rounds.push({ a: a.toString(), x0: x.toString(), steps, verdict: 'PASS (trivial)' });
      continue;
    }

    let passed = false;
    for (let r = 1n; r < s; r++) {
      x = (x * x) % n;
      steps.push({ label: `x² mod n (r=${r})`, value: x.toString() });
      if (x === n - 1n) { passed = true; break; }
    }

    if (passed) {
      rounds.push({ a: a.toString(), x0: steps[0].value, steps, verdict: 'PASS (found n-1)' });
    } else {
      rounds.push({ a: a.toString(), x0: steps[0].value, steps, verdict: 'FAIL → COMPOSITE' });
      return { result: 'COMPOSITE', s: s.toString(), d: d.toString(), rounds };
    }
  }

  return { result: 'PROBABLY_PRIME', s: s.toString(), d: d.toString(), rounds };
}

/* ═══ Prime Generation with Stats ═════════════════════════ */

/**
 * Generate prime with stats and 100-round verification.
 */
export function genPrimeWithStats(bits) {
  const start = performance.now();
  const { prime, candidates } = genPrime(bits);
  const genTime = performance.now() - start;

  // Verify with 100 rounds
  const verifyResult = millerRabin(prime, 100);

  return {
    prime: prime.toString(),
    primeBig: prime,
    candidates,
    bits,
    genTimeMs: genTime.toFixed(1),
    verified: verifyResult === 'PROBABLY_PRIME',
    theoretical: Math.round(bits * Math.LN2 / 2),
  };
}

/* ═══ Carmichael Demo (Enhanced) ═══════════════════════════ */

/**
 * Enhanced Carmichael demo with full Fermat trace.
 */
export function carmichaelDemoFull() {
  const n = 561n;
  // Fermat test: check a^(n-1) ≡ 1 mod n
  const fermatBases = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n];
  const fermatResults = fermatBases.map(a => {
    const result = modPowBig(a, n - 1n, n);
    const coprime = n % a !== 0n;
    return {
      base: Number(a),
      result: Number(result),
      passes: result === 1n,
      coprime,
      note: !coprime ? `${a} divides 561` : (result === 1n ? '✓ Passes' : '✗ Fails'),
    };
  });

  // Miller-Rabin with witness trace
  const mrTrace = millerRabinVerbose(n, 5);

  return {
    n: 561,
    factors: '3 × 11 × 17',
    fermatResults,
    fermatPasses: fermatResults.filter(r => r.passes).length,
    fermatTotal: fermatResults.length,
    millerRabin: mrTrace,
    note: '561 = 3 × 11 × 17 is the smallest Carmichael number. All bases coprime to 561 pass Fermat, but Miller-Rabin correctly identifies it as COMPOSITE.',
  };
}

/* ═══ Performance Benchmark ═══════════════════════════════ */

/**
 * Benchmark prime generation for a given bit size.
 * @param {number} bits
 * @param {number} trials — number of primes to generate
 */
export function benchPrimeGen(bits, trials = 5) {
  const results = [];
  let totalCandidates = 0;
  let totalTime = 0;

  for (let i = 0; i < trials; i++) {
    const start = performance.now();
    const { candidates } = genPrime(bits);
    const elapsed = performance.now() - start;
    results.push({ candidates, timeMs: elapsed.toFixed(1) });
    totalCandidates += candidates;
    totalTime += elapsed;
  }

  const avgCandidates = (totalCandidates / trials).toFixed(1);
  const theoretical = Math.round(bits * Math.LN2 / 2);

  return {
    bits,
    trials,
    results,
    avgCandidates,
    theoretical,
    avgTimeMs: (totalTime / trials).toFixed(1),
    ratio: (parseFloat(avgCandidates) / theoretical).toFixed(2),
  };
}
