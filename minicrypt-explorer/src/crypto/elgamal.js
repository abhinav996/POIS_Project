/**
 * PA#16 — ElGamal Public-Key Cryptosystem
 *
 * Based on DLP/DDH hardness. Reuses PA#11 DH group parameters.
 *
 * Key Generation: x ← Z_q, h = g^x mod p. pk=(p,g,q,h), sk=x.
 * Enc(pk, m): r ← Z_q, C = (g^r mod p, m·h^r mod p)
 * Dec(sk, c1, c2): m = c2 · (c1^x)^{-1} mod p
 *
 * Uses BigInt throughout. No library encryption.
 */

import { DLP_P, DLP_G, DLP_Q, modPow } from './owf.js';

export { DLP_P, DLP_G, DLP_Q };

/* ═══ Utility ═════════════════════════════════════════════ */

function randomExponent(q) {
  const qNum = Number(q);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    const buf = new Uint32Array(1);
    crypto.getRandomValues(buf);
    return BigInt(buf[0] % (qNum - 2)) + 2n;
  }
  return BigInt(Math.floor(Math.random() * (qNum - 2)) + 2);
}

function modInverseFermat(a, p) {
  // a^{-1} mod p = a^{p-2} mod p (Fermat's little theorem, p prime)
  return modPow(a, p - 2n, p);
}

/* ═══ Key Generation ═════════════════════════════════════ */

/**
 * ElGamal key generation.
 * sk = x (random in Z_q), pk = (p, g, q, h = g^x mod p)
 */
export function elgamalKeygen() {
  const x = randomExponent(DLP_Q);
  const h = modPow(DLP_G, x, DLP_P);
  return {
    sk: x,
    pk: { p: DLP_P, g: DLP_G, q: DLP_Q, h },
  };
}

/* ═══ Encryption ═════════════════════════════════════════ */

/**
 * ElGamal encryption.
 * @param {{ p, g, q, h }} pk — public key
 * @param {bigint} m — message as group element (m ∈ G, 1 ≤ m < p)
 * @returns {{ c1: bigint, c2: bigint, r: bigint }}
 */
export function elgamalEnc(pk, m) {
  const r = randomExponent(pk.q);
  const c1 = modPow(pk.g, r, pk.p);       // g^r mod p
  const c2 = (m * modPow(pk.h, r, pk.p)) % pk.p;  // m · h^r mod p
  return { c1, c2, r };
}

/* ═══ Decryption ═════════════════════════════════════════ */

/**
 * ElGamal decryption.
 * m = c2 · (c1^x)^{-1} mod p
 */
export function elgamalDec(sk, c1, c2, p = DLP_P) {
  const s = modPow(c1, sk, p);         // c1^x = g^(rx) = h^r
  const sInv = modInverseFermat(s, p);  // (h^r)^{-1}
  return (c2 * sInv) % p;
}

/* ═══ Message Conversion ═════════════════════════════════ */

/**
 * Convert string to group element (BigInt < p).
 */
export function msgToGroupElement(msg) {
  let hex = '';
  for (let i = 0; i < msg.length; i++) {
    hex += msg.charCodeAt(i).toString(16).padStart(2, '0');
  }
  let m = BigInt('0x' + (hex || '1'));
  // Ensure m < p and m > 0
  m = m % DLP_P;
  if (m === 0n) m = 1n;
  return m;
}

/**
 * Convert group element back to string.
 */
export function groupElementToMsg(m) {
  let hex = m.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  let msg = '';
  for (let i = 0; i < hex.length; i += 2) {
    const code = parseInt(hex.slice(i, i + 2), 16);
    if (code > 0 && code < 128) msg += String.fromCharCode(code);
  }
  return msg;
}

/* ═══ Malleability Attack (Task 3) ═══════════════════════ */

/**
 * Demonstrate malleability: given (c1, c2) for unknown m,
 * (c1, factor · c2 mod p) decrypts to factor · m mod p.
 */
export function malleabilityAttack(pk, sk, m, factor = 2n) {
  const { c1, c2 } = elgamalEnc(pk, m);
  
  // Original decryption
  const decOriginal = elgamalDec(sk, c1, c2, pk.p);

  // Malleable ciphertext: multiply c2 by factor
  const c2Modified = (c2 * factor) % pk.p;
  const decModified = elgamalDec(sk, c1, c2Modified, pk.p);

  // Expected: decModified = factor * m mod p
  const expected = (factor * m) % pk.p;

  return {
    originalM: m.toString(),
    factor: factor.toString(),
    c1: c1.toString(16),
    c2_original: c2.toString(16),
    c2_modified: c2Modified.toString(16),
    decOriginal: decOriginal.toString(),
    decModified: decModified.toString(),
    expected: expected.toString(),
    success: decModified === expected,
    note: decModified === expected
      ? `✅ Malleability confirmed: Dec(c₁, ${factor}·c₂) = ${factor}·m = ${expected}`
      : '❌ Unexpected result.',
  };
}

/**
 * Run malleability attack N times, return success rate.
 */
export function malleabilityBatch(pk, sk, trials = 10) {
  let successes = 0;
  const results = [];
  for (let i = 0; i < trials; i++) {
    const m = BigInt(Math.floor(Math.random() * Number(DLP_Q - 2n)) + 2);
    const r = malleabilityAttack(pk, sk, m, 2n);
    if (r.success) successes++;
    if (i < 5) results.push(r); // Show first 5
  }
  return {
    trials,
    successes,
    rate: `${successes}/${trials} (${((successes / trials) * 100).toFixed(0)}%)`,
    samples: results,
  };
}

/* ═══ CPA Game (Task 4) ═══════════════════════════════════ */

/**
 * IND-CPA game: adversary tries to distinguish encryptions of m0 vs m1.
 * With a large group (DDH-hard), advantage ≈ 0.
 */
export function cpaGame(pk, trials = 100) {
  let correct = 0;
  for (let i = 0; i < trials; i++) {
    const m0 = BigInt(Math.floor(Math.random() * Number(DLP_Q - 2n)) + 2);
    const m1 = BigInt(Math.floor(Math.random() * Number(DLP_Q - 2n)) + 2);
    
    // Challenger picks b ∈ {0,1}
    const b = Math.random() < 0.5 ? 0 : 1;
    const mb = b === 0 ? m0 : m1;
    const { c1, c2 } = elgamalEnc(pk, mb);

    // Adversary guesses randomly (no strategy can do better under DDH)
    const guess = Math.random() < 0.5 ? 0 : 1;
    if (guess === b) correct++;
  }
  return {
    trials,
    correct,
    advantage: Math.abs(correct / trials - 0.5).toFixed(3),
    note: `Adversary got ${correct}/${trials} correct (advantage ≈ ${Math.abs(correct / trials - 0.5).toFixed(3)}). Under DDH, advantage should be ≈ 0.`,
  };
}

/* ═══ Interface Aliases (Requirement #5) ═════════════════ */

/**
 * Enc(pk, m) — required interface alias for elgamalEnc.
 */
export const Enc = elgamalEnc;

/**
 * Dec(sk, c1, c2) — required interface alias for elgamalDec.
 */
export const Dec = elgamalDec;

/* ═══ Tiny Group Distinguisher (Requirement #4) ═════════ */

/**
 * Demonstrate CPA attack on tiny group where DDH is easy.
 * Uses q ≈ 2^10 so brute-force DLP is trivial → distinguisher succeeds.
 */
export function tinyGroupCpaGame(trials = 100) {
  // Tiny group: p = 2039 (prime), q = 1019 ((p-1)/2, also prime → safe prime)
  const tinyP = 2039n;
  const tinyQ = 1019n;
  const tinyG = 4n; // generator of order-q subgroup

  // Keygen in tiny group
  const x = BigInt(Math.floor(Math.random() * Number(tinyQ - 2n)) + 2);
  const h = modPow(tinyG, x, tinyP);
  // Brute-force DLP: find x such that g^x = h (feasible since q ≈ 1000)
  let recoveredX = 0n;
  for (let i = 0n; i < tinyQ; i++) {
    if (modPow(tinyG, i, tinyP) === h) {
      recoveredX = i;
      break;
    }
  }

  // Now adversary can decrypt any ciphertext → win CPA game with advantage ~1
  let correct = 0;
  for (let t = 0; t < trials; t++) {
    const m0 = BigInt(Math.floor(Math.random() * Number(tinyQ - 2n)) + 2);
    const m1 = BigInt(Math.floor(Math.random() * Number(tinyQ - 2n)) + 2);
    const b = Math.random() < 0.5 ? 0 : 1;
    const mb = b === 0 ? m0 : m1;

    const r = BigInt(Math.floor(Math.random() * Number(tinyQ - 2n)) + 2);
    const c1 = modPow(tinyG, r, tinyP);
    const c2 = (mb * modPow(h, r, tinyP)) % tinyP;

    // Adversary decrypts using recovered x
    const s = modPow(c1, recoveredX, tinyP);
    const sInv = modPow(s, tinyP - 2n, tinyP);
    const decM = (c2 * sInv) % tinyP;

    const guess = decM === m0 ? 0 : 1;
    if (guess === b) correct++;
  }

  return {
    tinyP: tinyP.toString(),
    tinyQ: tinyQ.toString(),
    recoveredX: recoveredX.toString(),
    trials,
    correct,
    advantage: Math.abs(correct / trials - 0.5).toFixed(3),
    note: `Tiny group (q ≈ 2^10): DLP solved by brute force. Adversary got ${correct}/${trials} correct (advantage ≈ ${Math.abs(correct / trials - 0.5).toFixed(3)}).`,
  };
}

/* ═══ CCA Failure Demo ═══════════════════════════════════ */

/**
 * Demonstrate CCA failure: attacker modifies ciphertext via
 * the decryption oracle to learn the plaintext.
 */
export function ccaFailDemo(pk, sk, m) {
  m = BigInt(m);
  const { c1, c2 } = elgamalEnc(pk, m);

  // Attacker multiplies c2 by factor=2, submits to decryption oracle
  const factor = 2n;
  const c2Mod = (c2 * factor) % pk.p;

  // Decryption oracle returns 2m (attacker recovers m by dividing)
  const oracleResponse = elgamalDec(sk, c1, c2Mod, pk.p);
  const recoveredM = (oracleResponse * modPow(factor, pk.p - 2n, pk.p)) % pk.p;

  return {
    originalM: m.toString(),
    c1: c1.toString(16),
    c2_original: c2.toString(16),
    c2_modified: c2Mod.toString(16),
    oracleResponse: oracleResponse.toString(),
    recoveredM: recoveredM.toString(),
    success: recoveredM === m,
    note: recoveredM === m
      ? '⚠️ CCA BROKEN: Attacker sent (c₁, 2·c₂) to decryption oracle → got 2m → recovered m.'
      : '❌ Recovery failed (unexpected).',
  };
}

