/**
 * PA#11 — Diffie-Hellman Key Exchange
 *
 * Protocol:
 *   Step 1: Alice samples a ← Z_q, sends A = g^a mod p
 *   Step 2: Bob   samples b ← Z_q, sends B = g^b mod p
 *   Step 3: Both compute K = g^(ab) mod p
 *
 * Includes: MITM attack demo, CDH hardness demonstration.
 * Reuses DLP_P, DLP_G, DLP_Q from owf.js for consistency.
 */

import { DLP_P, DLP_G, DLP_Q, modPow } from './owf.js';

export { DLP_P, DLP_G, DLP_Q };

/* ═══ Random Exponent Generation ═══════════════════════════ */

/**
 * Generate a random exponent in [2, q-1].
 * Uses crypto.getRandomValues where available, else Math.random fallback.
 */
function randomExponent(q) {
  // For our 32-bit toy q, generate a random BigInt in range
  const qNum = Number(q);
  let r;
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    const buf = new Uint32Array(1);
    crypto.getRandomValues(buf);
    r = BigInt(buf[0] % (qNum - 2)) + 2n;
  } else {
    r = BigInt(Math.floor(Math.random() * (qNum - 2)) + 2);
  }
  return r;
}

/* ═══ DH Protocol Steps ═══════════════════════════════════ */

/**
 * Alice Step 1: Sample private a, compute public A = g^a mod p.
 * @param {bigint} [a] — optional private exponent (auto-generated if not given)
 * @returns {{ a: bigint, A: bigint }}
 */
export function dhAliceStep1(a) {
  if (a === undefined || a === null) a = randomExponent(DLP_Q);
  else a = BigInt(a);
  const A = modPow(DLP_G, a, DLP_P);
  return { a, A };
}

/**
 * Bob Step 1: Sample private b, compute public B = g^b mod p.
 * @param {bigint} [b] — optional private exponent
 * @returns {{ b: bigint, B: bigint }}
 */
export function dhBobStep1(b) {
  if (b === undefined || b === null) b = randomExponent(DLP_Q);
  else b = BigInt(b);
  const B = modPow(DLP_G, b, DLP_P);
  return { b, B };
}

/**
 * Alice Step 2: Compute shared secret K = B^a mod p.
 */
export function dhAliceStep2(a, B) {
  return modPow(BigInt(B), BigInt(a), DLP_P);
}

/**
 * Bob Step 2: Compute shared secret K = A^b mod p.
 */
export function dhBobStep2(b, A) {
  return modPow(BigInt(A), BigInt(b), DLP_P);
}

/**
 * Full DH exchange: returns all intermediate values.
 */
export function dhFullExchange(aIn, bIn) {
  const alice = dhAliceStep1(aIn);
  const bob = dhBobStep1(bIn);
  const K_alice = dhAliceStep2(alice.a, bob.B);
  const K_bob = dhBobStep2(bob.b, alice.A);
  const match = K_alice === K_bob;

  return {
    alice: { a: alice.a, A: alice.A },
    bob: { b: bob.b, B: bob.B },
    K_alice,
    K_bob,
    match,
    p: DLP_P,
    g: DLP_G,
    q: DLP_Q,
  };
}


/* ═══ MITM Attack Demo ═════════════════════════════════════ */

/**
 * Eve performs a Man-in-the-Middle attack.
 *
 * 1. Eve intercepts Alice's A, substitutes A' = g^e mod p
 * 2. Eve intercepts Bob's B, substitutes B' = g^e mod p
 * 3. Eve shares K_AE with Alice, K_EB with Bob
 */
export function dhMITMAttack(aIn, bIn) {
  // Alice and Bob generate their values
  const alice = dhAliceStep1(aIn);
  const bob = dhBobStep1(bIn);

  // Eve generates her own exponent
  const e = randomExponent(DLP_Q);
  const E_A = modPow(DLP_G, e, DLP_P); // Eve's fake A' sent to Bob
  const E_B = modPow(DLP_G, e, DLP_P); // Eve's fake B' sent to Alice

  // Alice computes K with Eve's fake B' (thinks it's Bob's)
  const K_alice_eve = dhAliceStep2(alice.a, E_B);

  // Bob computes K with Eve's fake A' (thinks it's Alice's)
  const K_bob_eve = dhBobStep2(bob.b, E_A);

  // Eve computes both shared secrets
  const K_eve_alice = modPow(alice.A, e, DLP_P); // Eve's secret with Alice
  const K_eve_bob = modPow(bob.B, e, DLP_P);     // Eve's secret with Bob

  // What Alice and Bob THINK their shared secret is
  // vs what Eve actually holds
  return {
    alice: { a: alice.a, A: alice.A, K: K_alice_eve },
    bob: { b: bob.b, B: bob.B, K: K_bob_eve },
    eve: {
      e,
      E: E_A,
      K_with_alice: K_eve_alice,
      K_with_bob: K_eve_bob,
    },
    aliceMatchesEve: K_alice_eve === K_eve_alice,
    bobMatchesEve: K_bob_eve === K_eve_bob,
    aliceMatchesBob: K_alice_eve === K_bob_eve,
    note: 'Eve holds separate keys with both parties. Alice ≠ Bob but both match Eve.',
  };
}


/* ═══ CDH Hardness Demo ════════════════════════════════════ */

/**
 * Demonstrate CDH hardness: given g^a and g^b, brute-force g^(ab).
 * Uses small parameters for feasibility.
 */
export function cdhHardnessDemo() {
  const a = randomExponent(DLP_Q);
  const b = randomExponent(DLP_Q);
  const gA = modPow(DLP_G, a, DLP_P);
  const gB = modPow(DLP_G, b, DLP_P);
  const target = modPow(DLP_G, a * b % DLP_Q, DLP_P); // True K = g^(ab)

  // Trivial computation time (when a is known)
  const trivialStart = performance.now();
  const trivialK = modPow(gB, a, DLP_P);
  const trivialTime = performance.now() - trivialStart;

  // Brute-force: try to find x such that g^x = g^(ab), given g^a and g^b
  // This requires solving DLP on g^a (find a), then computing g^(ab)
  // For demo: brute-force DLP on a small range
  const maxSearch = 100000;
  const bruteStart = performance.now();
  let bruteFound = false;
  let bruteX = 0n;
  let bruteK = 0n;

  // Try to find 'a' by brute force (baby-step), then compute K
  for (let x = 0n; x < BigInt(maxSearch); x++) {
    if (modPow(DLP_G, x, DLP_P) === gA) {
      bruteFound = true;
      bruteX = x;
      bruteK = modPow(gB, x, DLP_P);
      break;
    }
  }
  const bruteTime = performance.now() - bruteStart;

  return {
    a: a.toString(16),
    b: b.toString(16),
    gA: gA.toString(16),
    gB: gB.toString(16),
    target: target.toString(16),
    trivial: {
      K: trivialK.toString(16),
      timeMs: trivialTime.toFixed(2),
      correct: trivialK === target,
    },
    bruteForce: {
      found: bruteFound,
      x: bruteX.toString(16),
      K: bruteK.toString(16),
      timeMs: bruteTime.toFixed(2),
      maxSearch,
      correct: bruteFound && bruteK === target,
    },
    speedup: bruteTime > 0 ? `${(bruteTime / Math.max(trivialTime, 0.001)).toFixed(0)}×` : 'N/A',
  };
}
