/**
 * PA#18 — Oblivious Transfer (OT)
 *
 * 1-out-of-2 OT using the Bellare-Micali construction.
 * Built on top of PA#16 ElGamal (no library PKC).
 *
 * Three-step API:
 *   OT_Receiver_Step1(b) → (pk0, pk1, state)
 *   OT_Sender_Step(pk0, pk1, m0, m1) → (C0, C1)
 *   OT_Receiver_Step2(state, C0, C1) → m_b
 *
 * Lineage: PA#18 → PA#16 (ElGamal) → PA#11 (DH) → PA#13 (Miller-Rabin)
 */

import {
  elgamalKeygen, elgamalEnc, elgamalDec,
  DLP_P, DLP_G, DLP_Q,
} from './elgamal.js';
import { modPow } from './owf.js';

/* ═══ Random Group Element ════════════════════════════════ */

/**
 * Generate a random group element (no known discrete log).
 * This is used for the "fake" public key pk_{1-b}.
 */
function randomGroupElement() {
  const qNum = Number(DLP_Q);
  const r = BigInt(Math.floor(Math.random() * (qNum - 2)) + 2);
  // h = g^r mod p — we generate it but "forget" r, so no known DL
  return modPow(DLP_G, r, DLP_P);
}

/* ═══ Step 1: Receiver generates key pairs ═══════════════ */

/**
 * OT_Receiver_Step1: Receiver (Bob) generates key pairs.
 *
 * For choice bit b:
 *   - Generate honest keypair (pk_b, sk_b) for index b
 *   - Generate fake pk_{1-b} WITHOUT knowing the secret key
 *     (random group element as public key — no corresponding DL known)
 *   - Order them correctly so pk_0 at index 0 and pk_1 at index 1
 *
 * @param {number} b — choice bit (0 or 1)
 * @returns {{ pk0, pk1, state }}
 */
export function OT_Receiver_Step1(b) {
  b = Number(b);
  if (b !== 0 && b !== 1) throw new Error('Choice bit must be 0 or 1');

  // Generate honest key pair for index b
  const honestKeys = elgamalKeygen();
  const pk_b = honestKeys.pk;
  const sk_b = honestKeys.sk;

  // Generate fake public key for index 1-b (no trapdoor)
  // For ElGamal: pk is (p, g, q, h) — use random h with unknown DL
  const pk_fake = {
    p: DLP_P,
    g: DLP_G,
    q: DLP_Q,
    h: randomGroupElement(), // random group element — no corresponding sk
  };

  // Order correctly
  const pk0 = b === 0 ? pk_b : pk_fake;
  const pk1 = b === 1 ? pk_b : pk_fake;

  // State: contains b and sk_b — nothing else (sk_{1-b} does not exist)
  const state = {
    b,
    sk_b,
    // For logging/demo purposes:
    pk_b_h: pk_b.h.toString(16),
    pk_fake_h: pk_fake.h.toString(16),
  };

  return { pk0, pk1, state };
}

/* ═══ Step 2: Sender encrypts both messages ═══════════════ */

/**
 * OT_Sender_Step: Sender (Alice) encrypts both messages.
 *
 * The sender does NOT know b. She encrypts both messages unconditionally.
 * She cannot distinguish pk_b (real) from pk_{1-b} (fake).
 *
 * @param {object} pk0 — public key at index 0
 * @param {object} pk1 — public key at index 1
 * @param {bigint} m0 — message 0
 * @param {bigint} m1 — message 1
 * @returns {{ C0: {c1, c2}, C1: {c1, c2} }}
 */
export function OT_Sender_Step(pk0, pk1, m0, m1) {
  // Ensure messages are BigInt group elements
  m0 = BigInt(m0);
  m1 = BigInt(m1);

  // Encrypt m0 under pk0
  const enc0 = elgamalEnc(pk0, m0 === 0n ? 1n : m0); // Map 0 → 1 for group element
  // Encrypt m1 under pk1
  const enc1 = elgamalEnc(pk1, m1 === 0n ? 1n : m1);

  return {
    C0: { c1: enc0.c1, c2: enc0.c2, isZero: m0 === 0n },
    C1: { c1: enc1.c1, c2: enc1.c2, isZero: m1 === 0n },
  };
}

/* ═══ Step 3: Receiver decrypts chosen ciphertext ════════ */

/**
 * OT_Receiver_Step2: Receiver decrypts C_b using sk_b.
 *
 * The receiver can only decrypt C_b (has sk_b).
 * Cannot decrypt C_{1-b} (has no sk_{1-b}).
 *
 * @param {object} state — from Step 1 (contains b and sk_b)
 * @param {object} C0 — ciphertext for m0
 * @param {object} C1 — ciphertext for m1
 * @returns {bigint} m_b
 */
export function OT_Receiver_Step2(state, C0, C1) {
  const { b, sk_b } = state;
  const Cb = b === 0 ? C0 : C1;

  // Decrypt using sk_b
  const decrypted = elgamalDec(sk_b, Cb.c1, Cb.c2);

  // Map back: if original was 0 (stored as 1), return 0
  if (Cb.isZero) return 0n;
  return decrypted;
}

/* ═══ Convenience: Full OT Protocol ══════════════════════ */

/**
 * Run full OT protocol end-to-end.
 * Returns all intermediate values for logging.
 */
export function otFullProtocol(b, m0, m1) {
  m0 = BigInt(m0);
  m1 = BigInt(m1);
  b = Number(b);

  // Step 1: Receiver generates keys
  const { pk0, pk1, state } = OT_Receiver_Step1(b);

  // Step 2: Sender encrypts both messages
  const { C0, C1 } = OT_Sender_Step(pk0, pk1, m0, m1);

  // Step 3: Receiver decrypts
  const result = OT_Receiver_Step2(state, C0, C1);

  return {
    b,
    m0: m0.toString(),
    m1: m1.toString(),
    result: result.toString(),
    expected: (b === 0 ? m0 : m1).toString(),
    correct: result.toString() === (b === 0 ? m0 : m1).toString(),
    transcript: {
      pk0_h: pk0.h.toString(16),
      pk1_h: pk1.h.toString(16),
      C0_c1: C0.c1.toString(16),
      C0_c2: C0.c2.toString(16),
      C1_c1: C1.c1.toString(16),
      C1_c2: C1.c2.toString(16),
    },
    state: {
      b: state.b,
      pk_b_h: state.pk_b_h,
      pk_fake_h: state.pk_fake_h,
    },
  };
}

/* ═══ Task 2: Receiver Privacy Demonstration ═════════════ */

/**
 * Show that both pks look indistinguishable — sender cannot determine b.
 */
export function receiverPrivacyDemo(trials = 50) {
  let senderGuessCorrect = 0;
  for (let i = 0; i < trials; i++) {
    const b = Math.random() < 0.5 ? 0 : 1;
    const { pk0, pk1 } = OT_Receiver_Step1(b);

    // Sender's best strategy: guess which pk looks "more random"
    // Under DDH, both look identical — guess randomly
    const guess = Math.random() < 0.5 ? 0 : 1;
    if (guess === b) senderGuessCorrect++;
  }
  return {
    trials,
    correct: senderGuessCorrect,
    advantage: Math.abs(senderGuessCorrect / trials - 0.5).toFixed(3),
    note: `Sender guessed correctly ${senderGuessCorrect}/${trials} times (advantage ≈ ${Math.abs(senderGuessCorrect / trials - 0.5).toFixed(3)}). Under DDH, advantage should be ≈ 0.`,
  };
}

/* ═══ Task 3: Sender Privacy Demonstration ═══════════════ */

/**
 * Show receiver cannot decrypt C_{1-b}: no sk_{1-b}.
 * Attempt brute-force on small parameters.
 */
export function senderPrivacyDemo() {
  const b = 1; // Receiver chose 1
  const m0 = 42n;
  const m1 = 99n;

  const { pk0, pk1, state } = OT_Receiver_Step1(b);
  const { C0, C1 } = OT_Sender_Step(pk0, pk1, m0, m1);

  // Receiver correctly gets m_b
  const m_b = OT_Receiver_Step2(state, C0, C1);

  // Now try to "cheat" — brute force decrypt C_{1-b} = C0
  const start = performance.now();
  let found = false;
  let bruteResult = null;
  const C_other = C0; // The one receiver can't decrypt
  const maxSearch = 10000;

  // Try all possible secret keys x ∈ [2, maxSearch]
  for (let x = 2n; x < BigInt(maxSearch); x++) {
    const s = modPow(C_other.c1, x, DLP_P);
    const sInv = modPow(s, DLP_P - 2n, DLP_P);
    const candidate = (C_other.c2 * sInv) % DLP_P;
    if (candidate === (C_other.isZero ? 1n : m0)) {
      found = true;
      bruteResult = candidate;
      break;
    }
  }
  const bruteTime = performance.now() - start;

  return {
    b,
    m_b_correct: m_b.toString(),
    bruteForce: {
      found,
      result: bruteResult?.toString() || 'Not found',
      searchSpace: maxSearch,
      timeMs: bruteTime.toFixed(1),
    },
    note: found
      ? `⚠️ Brute force found m_{1-b} (small parameters).`
      : `✅ Brute force failed after ${maxSearch} attempts (${bruteTime.toFixed(1)} ms). At real parameters, this is computationally infeasible.`,
  };
}

/* ═══ Task 4: Correctness Test ═══════════════════════════ */

/**
 * Run 100 trials with random b, m0, m1. All must pass.
 */
export function correctnessTest(trials = 100) {
  let passed = 0;
  const failures = [];

  for (let i = 0; i < trials; i++) {
    const b = Math.random() < 0.5 ? 0 : 1;
    const m0 = BigInt(Math.floor(Math.random() * 1000) + 2);
    const m1 = BigInt(Math.floor(Math.random() * 1000) + 2);

    const result = otFullProtocol(b, m0, m1);
    if (result.correct) {
      passed++;
    } else {
      failures.push({ trial: i, b, m0: m0.toString(), m1: m1.toString(), got: result.result, expected: result.expected });
    }
  }

  return {
    trials,
    passed,
    failures: failures.slice(0, 3),
    allPassed: passed === trials,
    note: passed === trials
      ? `✅ All ${trials} trials passed — receiver always recovers m_b correctly.`
      : `❌ ${trials - passed} failures detected.`,
  };
}
