/**
 * PA#9 — Birthday Attack (Collision Finding)
 *
 * Two approaches:
 * 1. Naive birthday (hashtable-based): O(2^(n/2)) time, O(2^(n/2)) space
 * 2. Floyd's cycle detection: O(2^(n/2)) time, O(1) space
 *
 * Attacks truncated DLP hash and toy hashes.
 */

import { dlpHash } from './dlpHash.js';
import { bytesToHexLocal } from './merkleDamgard.js';

/* ═══ Toy Hash Functions ═══════════════════════════════════ */

/**
 * Deliberately weak toy hash with n output bits.
 * Uses a simple LCG-like mixing for speed.
 * @param {string} input
 * @param {number} n — output bit length (8, 10, 12, 14, 16)
 * @returns {string} hex output (truncated to n bits)
 */
export function toyHash(input, n) {
  let hash = 0x811c9dc5; // FNV offset basis
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = (hash * 0x01000193) >>> 0; // FNV prime multiply
  }
  // Truncate to n bits
  const mask = (1 << n) - 1;
  const truncated = hash & mask;
  return truncated.toString(16).padStart(Math.ceil(n / 4), '0');
}

/**
 * DLP hash truncated to n bits.
 */
export function dlpHashTruncated(input, n) {
  const result = dlpHash(input, n);
  return result.truncatedHex || result.digestHex;
}


/* ═══ Approach 1: Naive Birthday (Hashtable-Based) ═════════ */

/**
 * Naive birthday attack using a Map for O(1) lookup.
 *
 * @param {function} hashFn — hashFn(input) → hex string
 * @param {number} maxTrials
 * @param {function} [onProgress] — callback(evaluations)
 * @returns {{ found, input1, input2, hash, evaluations, steps: Array }}
 */
export function naiveBirthdayAttack(hashFn, maxTrials = 100000, onProgress) {
  const seen = new Map();
  const steps = [];

  for (let i = 0; i < maxTrials; i++) {
    const input = `x_${i}_${(i * 2654435761 >>> 0).toString(36)}`;
    const hash = hashFn(input);

    if (seen.has(hash)) {
      const prevInput = seen.get(hash);
      if (prevInput !== input) {
        return {
          found: true,
          input1: prevInput,
          input2: input,
          hash,
          evaluations: i + 1,
          steps,
        };
      }
    }
    seen.set(hash, input);
    if (onProgress && i % 20 === 0) {
      steps.push({ eval: i + 1, uniqueHashes: seen.size });
      onProgress(i + 1);
    }
  }

  return { found: false, evaluations: maxTrials, steps };
}


/* ═══ Approach 2: Floyd's Cycle Detection ══════════════════ */

/**
 * Floyd's cycle-finding (tortoise-and-hare) birthday attack.
 * Treats hash as f: {0,1}^n → {0,1}^n and finds a cycle.
 *
 * @param {function} hashFn — hashFn(input) → hex string
 * @param {string} x0 — starting value
 * @param {number} maxSteps
 * @returns {{ found, input1, input2, hash, evaluations }}
 */
export function floydBirthdayAttack(hashFn, x0 = 'seed_0', maxSteps = 500000) {
  let evaluations = 0;

  // Phase 1: Find meeting point
  let tortoise = hashFn(x0); evaluations++;
  let hare = hashFn(hashFn(x0)); evaluations += 2;

  let safetyCounter = 0;
  while (tortoise !== hare && safetyCounter < maxSteps) {
    tortoise = hashFn(tortoise); evaluations++;
    hare = hashFn(hashFn(hare)); evaluations += 2;
    safetyCounter++;
  }

  if (tortoise !== hare) {
    return { found: false, evaluations, message: 'Cycle not found within step limit.' };
  }

  // Phase 2: Find collision (entry point of cycle)
  let ptr1 = x0;
  let ptr2 = tortoise;
  safetyCounter = 0;

  while (safetyCounter < maxSteps) {
    const h1 = hashFn(ptr1); evaluations++;
    const h2 = hashFn(ptr2); evaluations++;

    if (h1 === h2 && ptr1 !== ptr2) {
      return {
        found: true,
        input1: ptr1,
        input2: ptr2,
        hash: h1,
        evaluations,
      };
    }

    ptr1 = h1;
    ptr2 = h2;
    safetyCounter++;
  }

  return { found: false, evaluations, message: 'Collision extraction failed.' };
}


/* ═══ Task 3: Attack Toy Hashes ════════════════════════════ */

/**
 * Run birthday attack on toy hashes for various n values.
 * @param {number[]} nValues — e.g. [8, 12, 16]
 * @returns {Array<{ n, expected, naive, floyd }>}
 */
export function attackToyHashes(nValues = [8, 12, 16]) {
  return nValues.map(n => {
    const hashFn = (input) => toyHash(input, n);
    const expected = Math.round(Math.pow(2, n / 2));

    const naive = naiveBirthdayAttack(hashFn, expected * 10);
    const floyd = floydBirthdayAttack(hashFn, 'seed_start');

    return {
      n,
      expected,
      naive: {
        found: naive.found,
        evaluations: naive.evaluations,
        ratio: (naive.evaluations / expected).toFixed(2),
        input1: naive.input1,
        input2: naive.input2,
        hash: naive.hash,
      },
      floyd: {
        found: floyd.found,
        evaluations: floyd.evaluations,
        ratio: (floyd.evaluations / expected).toFixed(2),
        input1: floyd.input1,
        input2: floyd.input2,
        hash: floyd.hash,
      },
    };
  });
}


/* ═══ Task 4: Attack Truncated DLP Hash ════════════════════ */

/**
 * Run birthday attack on truncated DLP hash.
 */
export function attackDLPHash(n = 16) {
  const hashFn = (input) => dlpHashTruncated(input, n);
  const expected = Math.round(Math.pow(2, n / 2));

  const result = naiveBirthdayAttack(hashFn, expected * 10);

  return {
    n,
    expected,
    evaluations: result.evaluations,
    ratio: (result.evaluations / expected).toFixed(2),
    found: result.found,
    input1: result.input1,
    input2: result.input2,
    hash: result.hash,
    message: result.found
      ? `Collision found after ${result.evaluations} evals (expected ~${expected}). Ratio: ${(result.evaluations / expected).toFixed(2)}×`
      : 'No collision found.',
  };
}


/* ═══ Task 5: Empirical Birthday Curve ═════════════════════ */

/**
 * Run multiple trials to build empirical birthday distribution.
 * @param {number} n — output bits
 * @param {number} trials — number of independent trials
 * @returns {{ n, trials, data: Array<{k, empiricalP}>, theoreticalCurve: Array }}
 */
export function birthdayCurve(n = 12, trials = 100) {
  const expected = Math.pow(2, n / 2);
  const collisionCounts = [];

  for (let t = 0; t < trials; t++) {
    const hashFn = (input) => toyHash(input + `_trial${t}`, n);
    const result = naiveBirthdayAttack(hashFn, Math.round(expected * 5));
    collisionCounts.push(result.evaluations);
  }

  // Sort and bin
  collisionCounts.sort((a, b) => a - b);
  const maxK = Math.max(...collisionCounts);

  // Empirical CDF
  const empiricalCDF = [];
  for (let k = 0; k <= maxK; k += Math.max(1, Math.floor(maxK / 50))) {
    const count = collisionCounts.filter(c => c <= k).length;
    empiricalCDF.push({ k, empiricalP: count / trials });
  }

  // Theoretical curve: P(k) = 1 - e^(-k(k-1)/2^(n+1))
  const theoreticalCurve = [];
  for (let k = 0; k <= maxK; k += Math.max(1, Math.floor(maxK / 50))) {
    const p = 1 - Math.exp(-k * (k - 1) / Math.pow(2, n + 1));
    theoreticalCurve.push({ k, theoreticalP: Math.min(1, p) });
  }

  const median = collisionCounts[Math.floor(trials / 2)];
  const mean = collisionCounts.reduce((a, b) => a + b, 0) / trials;

  return {
    n,
    trials,
    expected: Math.round(expected),
    median,
    mean: Math.round(mean),
    empiricalCDF,
    theoreticalCurve,
  };
}


/* ═══ Task 6: MD5 / SHA-1 Context ══════════════════════════ */

export function hashSecurityContext() {
  const cpuSpeed = 1e9; // 10^9 hashes/sec
  return [
    {
      hash: 'MD5',
      outputBits: 128,
      collisionCost: '2^64',
      seconds: Math.pow(2, 64) / cpuSpeed,
      years: Math.pow(2, 64) / (cpuSpeed * 365.25 * 24 * 3600),
      status: 'BROKEN (2005)',
      note: `At ${cpuSpeed.toExponential(0)} hashes/sec: ~${(Math.pow(2, 64) / (cpuSpeed * 365.25 * 24 * 3600)).toExponential(1)} years`,
    },
    {
      hash: 'SHA-1',
      outputBits: 160,
      collisionCost: '2^80',
      seconds: Math.pow(2, 80) / cpuSpeed,
      years: Math.pow(2, 80) / (cpuSpeed * 365.25 * 24 * 3600),
      status: 'BROKEN (2017)',
      note: `At ${cpuSpeed.toExponential(0)} hashes/sec: ~${(Math.pow(2, 80) / (cpuSpeed * 365.25 * 24 * 3600)).toExponential(1)} years`,
    },
    {
      hash: 'SHA-256',
      outputBits: 256,
      collisionCost: '2^128',
      seconds: Math.pow(2, 128) / cpuSpeed,
      years: Math.pow(2, 128) / (cpuSpeed * 365.25 * 24 * 3600),
      status: 'SECURE',
      note: `At ${cpuSpeed.toExponential(0)} hashes/sec: ~${(Math.pow(2, 128) / (cpuSpeed * 365.25 * 24 * 3600)).toExponential(1)} years — heat death of universe is ~10^100 years`,
    },
  ];
}
