/**
 * PA#14 — Chinese Remainder Theorem & Breaking Textbook RSA
 *
 * Provides:
 *  - crt(residues, moduli)          — generic CRT solver
 *  - rsaDecCRT(sk, c)              — Garner's algorithm for fast RSA decryption
 *  - hastadAttack(ciphertexts, moduli, e) — Håstad's broadcast attack
 *  - integerNthRoot(x, n)          — Newton's method for integer n-th root
 *
 * Uses modPowBig, modInverse, extGCD from rsa.js (own implementations).
 */

import {
  modPowBig, modInverse, extGCD,
  rsaKeygen, rsaEncrypt, rsaDecrypt, msgToBigInt, bigIntToMsg,
  pkcs15Encrypt,
} from './rsa.js';

export { modPowBig, modInverse };

/* ═══ CRT Solver ══════════════════════════════════════════ */

/**
 * Chinese Remainder Theorem solver.
 * Given residues [a1, a2, ..., ak] and pairwise coprime moduli [n1, n2, ..., nk],
 * returns unique x mod N (N = ∏ni) satisfying x ≡ ai (mod ni) for all i.
 *
 * x = Σ ai · Mi · (Mi⁻¹ mod ni) (mod N)
 * where Mi = N / ni
 */
export function crt(residues, moduli) {
  const k = residues.length;
  if (k !== moduli.length) throw new Error('residues and moduli must have same length');

  // Compute N = product of all moduli
  let N = 1n;
  for (let i = 0; i < k; i++) N *= moduli[i];

  let x = 0n;
  const steps = [];

  for (let i = 0; i < k; i++) {
    const ai = residues[i];
    const ni = moduli[i];
    const Mi = N / ni;
    const MiInv = modInverse(Mi, ni);
    const term = (ai * Mi % N * MiInv % N) % N;
    x = (x + term) % N;

    steps.push({
      i,
      ai: ai.toString(),
      ni: ni.toString(),
      Mi: Mi.toString(),
      MiInv: MiInv.toString(),
      term: term.toString(),
    });
  }

  x = ((x % N) + N) % N;
  return { x, N, steps };
}


/* ═══ CRT-Based RSA Decryption (Garner's Algorithm) ═══════ */

/**
 * RSA decryption using CRT (Garner's Algorithm).
 * ~4× faster than standard RSA decryption.
 *
 * sk must include: { p, q, dp, dq, qInv, d, N }
 */
export function rsaDecCRT(sk, c) {
  const { p, q, dp, dq, qInv } = sk;

  // Step 1: m_p = c^(dp) mod p
  const mp = modPowBig(c, dp, p);

  // Step 2: m_q = c^(dq) mod q
  const mq = modPowBig(c, dq, q);

  // Step 3: Garner's recombination
  // h = qInv · (mp - mq) mod p
  let h = (qInv * ((mp - mq + p) % p)) % p;

  // m = mq + h · q
  const m = mq + h * q;

  return { m, mp, mq, h };
}

/**
 * Verify CRT decryption matches standard decryption.
 */
export function verifyCRTDecryption(keys, numTests = 20) {
  const results = [];
  let allMatch = true;

  for (let i = 0; i < numTests; i++) {
    // Random message < N
    const mBig = BigInt(Math.floor(Math.random() * Number.MAX_SAFE_INTEGER));
    const c = rsaEncrypt(keys.pk, mBig);

    const standardM = rsaDecrypt(keys.sk, c);
    const { m: crtM } = rsaDecCRT(keys.sk, c);

    const match = standardM === crtM;
    if (!match) allMatch = false;

    results.push({
      m: mBig.toString(16),
      standardDec: standardM.toString(16),
      crtDec: crtM.toString(16),
      match,
    });
  }

  return { results, allMatch, tests: numTests };
}


/* ═══ Performance Comparison ══════════════════════════════ */

/**
 * Benchmark standard vs CRT decryption.
 */
export function benchDecryption(keys, numDecryptions = 100) {
  // Generate test ciphertexts
  const ciphertexts = [];
  for (let i = 0; i < numDecryptions; i++) {
    const m = BigInt(Math.floor(Math.random() * Number.MAX_SAFE_INTEGER));
    ciphertexts.push(rsaEncrypt(keys.pk, m));
  }

  // Standard decryption
  const stdStart = performance.now();
  for (const c of ciphertexts) rsaDecrypt(keys.sk, c);
  const stdTime = performance.now() - stdStart;

  // CRT decryption
  const crtStart = performance.now();
  for (const c of ciphertexts) rsaDecCRT(keys.sk, c);
  const crtTime = performance.now() - crtStart;

  return {
    numDecryptions,
    standardMs: stdTime.toFixed(1),
    crtMs: crtTime.toFixed(1),
    speedup: (stdTime / Math.max(crtTime, 0.01)).toFixed(2) + '×',
    keyBits: keys.pk.N.toString(2).length,
  };
}


/* ═══ Integer N-th Root (Newton's Method) ═════════════════ */

/**
 * Compute the integer n-th root of x using Newton's method.
 * Returns ⌊x^(1/n)⌋.
 * Implemented from scratch — no library.
 */
export function integerNthRoot(x, n) {
  if (x <= 0n) return 0n;
  if (n === 1n) return x;

  const nBI = BigInt(n);

  // Initial guess using bit length
  const bitLen = x.toString(2).length;
  let guess = 1n << (BigInt(Math.ceil(bitLen / Number(nBI))) + 1n);

  // Newton's iteration: guess = ((n-1)*guess + x / guess^(n-1)) / n
  while (true) {
    // Compute guess^(n-1)
    let gPow = 1n;
    for (let i = 1n; i < nBI; i++) gPow *= guess;

    const nextGuess = ((nBI - 1n) * guess + x / gPow) / nBI;

    if (nextGuess >= guess) break;
    guess = nextGuess;
  }

  // Verify and adjust
  let result = guess;
  // Check result^n <= x
  let rPow = 1n;
  for (let i = 0n; i < nBI; i++) rPow *= result;
  if (rPow > x) result--;

  // Check (result+1)^n
  let r1Pow = 1n;
  for (let i = 0n; i < nBI; i++) r1Pow *= (result + 1n);
  if (r1Pow <= x) result++;

  return result;
}


/* ═══ Håstad's Broadcast Attack ═══════════════════════════ */

/**
 * Håstad's Broadcast Attack.
 * Given e ciphertexts c_i = m^e mod N_i (same m, different N_i, same small e),
 * recover m using CRT + integer e-th root.
 *
 * @param {bigint[]} ciphertexts — [c1, c2, ..., ce]
 * @param {bigint[]} moduli — [N1, N2, ..., Ne]
 * @param {bigint} e — public exponent
 * @returns {{ m, mPowE, success, steps }}
 */
export function hastadAttack(ciphertexts, moduli, e) {
  // Step 1: CRT to recover x = m^e mod (N1·N2·...·Ne)
  const crtResult = crt(ciphertexts, moduli);
  const mPowE = crtResult.x;

  // Step 2: Integer e-th root
  const m = integerNthRoot(mPowE, e);

  // Verify: m^e should equal mPowE
  let mPow = 1n;
  for (let i = 0n; i < e; i++) mPow *= m;
  const success = mPow === mPowE;

  return {
    m,
    mPowE: mPowE.toString(),
    N_product: crtResult.N.toString(),
    success,
    crtSteps: crtResult.steps,
    recovered: bigIntToMsg(m),
  };
}


/* ═══ Full Håstad Demo ════════════════════════════════════ */

/**
 * Full Håstad demo: generate 3 RSA keys with e=3, encrypt same message, attack.
 */
export function hastadDemo(message, keyBits = 64) {
  // Generate 3 independent RSA key pairs with e=3
  const keys = [];
  for (let i = 0; i < 3; i++) {
    let k;
    // Need primes where gcd(3, φ(N)) = 1 → p,q ≢ 1 mod 3
    let attempts = 0;
    while (true) {
      attempts++;
      k = rsaKeygen(keyBits);
      // Check e=3 works: gcd(3, φ(N)) = 1
      const { gcd } = extGCD(3n, k.phi);
      if (gcd === 1n) {
        // Recompute d for e=3
        const d3 = modInverse(3n, k.phi);
        k.pk = { N: k.N, e: 3n };
        k.sk = { ...k.sk, e: 3n, d: d3, dp: d3 % (k.p - 1n), dq: d3 % (k.q - 1n) };
        k.e = 3n;
        k.d = d3;
        break;
      }
      if (attempts > 100) throw new Error('Cannot find suitable primes for e=3');
    }
    keys.push(k);
  }

  const mBig = msgToBigInt(message);

  // Textbook encryption with e=3
  const ciphertexts = keys.map(k => rsaEncrypt(k.pk, mBig));
  const moduli = keys.map(k => k.N);

  // Attack
  const attackResult = hastadAttack(ciphertexts, moduli, 3n);

  // Attack boundary: max message bytes where m³ < N1·N2·N3
  const N_product = moduli.reduce((a, b) => a * b, 1n);
  const maxM = integerNthRoot(N_product, 3n);
  const maxBytes = Math.floor(maxM.toString(16).length / 2);

  return {
    message,
    mBig: mBig.toString(),
    keys: keys.map((k, i) => ({
      i,
      N: k.N.toString(16),
      p: k.p.toString(16),
      q: k.q.toString(16),
      c: ciphertexts[i].toString(16),
    })),
    attack: attackResult,
    maxMessageBytes: maxBytes,
    N_product: N_product.toString(),
  };
}


/* ═══ Padding Defeats Attack ══════════════════════════════ */

/**
 * Show that PKCS#1 v1.5 padding defeats Håstad's attack.
 */
export function hastadPaddedDemo(message, keyBits = 128) {
  // Need larger keys for PKCS padding
  const keys = [];
  for (let i = 0; i < 3; i++) {
    let k;
    let attempts = 0;
    while (true) {
      attempts++;
      k = rsaKeygen(keyBits);
      const { gcd } = extGCD(3n, k.phi);
      if (gcd === 1n) {
        const d3 = modInverse(3n, k.phi);
        k.pk = { N: k.N, e: 3n };
        k.sk = { ...k.sk, e: 3n, d: d3 };
        k.e = 3n;
        k.d = d3;
        break;
      }
      if (attempts > 100) throw new Error('Cannot find suitable primes for e=3');
    }
    keys.push(k);
  }

  const msgBytes = new Uint8Array([...message].map(c => c.charCodeAt(0)));

  // Padded encryption — each produces different padded plaintext
  const paddedEncs = keys.map(k => {
    try {
      return pkcs15Encrypt(k.pk, msgBytes);
    } catch {
      return null;
    }
  });

  if (paddedEncs.some(e => e === null)) {
    return { error: 'Key too small for PKCS padding. Increase key bits.' };
  }

  const ciphertexts = paddedEncs.map(e => e.c);
  const moduli = keys.map(k => k.N);

  // Attack the padded ciphertexts
  const attackResult = hastadAttack(ciphertexts, moduli, 3n);

  // The recovered message should NOT match the original
  const paddingsDiffer = paddedEncs[0].psHex !== paddedEncs[1].psHex;

  return {
    message,
    paddingsDiffer,
    ps: paddedEncs.map((e, i) => ({ i, ps: e.psHex.slice(0, 16) + '...' })),
    attackRecovered: attackResult.recovered,
    attackSuccess: attackResult.success,
    cubeRootIsExact: attackResult.success,
    failed: !attackResult.success || attackResult.recovered !== message,
    note: attackResult.success && attackResult.recovered === message
      ? '⚠️ Attack unexpectedly succeeded (should not happen with random padding)'
      : '✅ Attack failed: padded plaintexts differ, cube root is not exact, garbage recovered.',
  };
}
