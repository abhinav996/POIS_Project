/**
 * PA#19 — Secure AND Gate (via OT)
 *
 * Secure 2-party computation of basic gates:
 *   AND(a, b) — uses PA#18 OT as subroutine
 *   XOR(a, b) — additive secret sharing (free, no OT)
 *   NOT(a)    — local flip (free, no communication)
 *
 * Lineage: PA#19 → PA#18 (OT) → PA#16 (ElGamal) → PA#11 (DH) → PA#13
 *
 * Privacy:
 *   (a) Bob learns nothing about a beyond a ∧ b:
 *       - b=0: Bob receives m₀=0 regardless of a — learns nothing
 *       - b=1: Bob receives m₁=a — but this IS the output a∧1 = a
 *       - OT receiver privacy ensures Bob never sees m_{1-b}
 *   (b) Alice learns nothing about b:
 *       - Alice is OT sender; sees (pk₀, pk₁) from Bob
 *       - OT sender privacy guarantees indistinguishable keys
 *       - Therefore Alice cannot determine b
 */

import {
  OT_Receiver_Step1, OT_Sender_Step, OT_Receiver_Step2,
} from './ot.js';

/* ═══ Task 1 — Secure AND from OT ═══════════════════════ */

/**
 * Secure AND(a, b) using OT.
 *
 * Alice (Sender): has bit a, sets OT messages (m₀, m₁) = (0, a)
 * Bob (Receiver): has bit b, uses choice bit b in OT
 * Bob receives m_b = a · b = a ∧ b
 *
 * Must call ONLY OT_Sender_Step and OT_Receiver_Step1/2.
 * Must NOT access the other party's input directly.
 *
 * @param {number} a — Alice's bit (0 or 1)
 * @param {number} b — Bob's bit (0 or 1)
 * @returns {{ result, steps, transcript }}
 */
export function secureAND(a, b) {
  a = Number(a);
  b = Number(b);

  const steps = [];

  // Step 1: Alice sets up OT sender messages: (m₀, m₁) = (0, a)
  const m0 = 0n;
  const m1 = BigInt(a);
  steps.push({
    step: 1,
    actor: 'Alice (Sender)',
    action: `Sets OT messages: (m₀, m₁) = (0, ${a})`,
  });

  // Step 2: Bob runs OT Receiver Step 1 with choice bit b
  const { pk0, pk1, state } = OT_Receiver_Step1(b);
  steps.push({
    step: 2,
    actor: 'Bob (Receiver)',
    action: `Generates key pairs with choice bit b = ${b}`,
    detail: `pk₀.h = ${pk0.h.toString(16).slice(0, 8)}..., pk₁.h = ${pk1.h.toString(16).slice(0, 8)}...`,
  });

  // Step 3: Bob sends (pk₀, pk₁) to Alice. Alice encrypts both.
  const { C0, C1 } = OT_Sender_Step(pk0, pk1, m0, m1);
  steps.push({
    step: 3,
    actor: 'Alice (Sender)',
    action: `Encrypts: C₀ = Enc(pk₀, ${m0}), C₁ = Enc(pk₁, ${m1})`,
    detail: `C₀.c1 = ${C0.c1.toString(16).slice(0, 8)}..., C₁.c1 = ${C1.c1.toString(16).slice(0, 8)}...`,
  });

  // Step 4: Bob decrypts C_b
  const resultBig = OT_Receiver_Step2(state, C0, C1);
  const result = Number(resultBig);
  steps.push({
    step: 4,
    actor: 'Bob (Receiver)',
    action: `Decrypts C_${b}: m_${b} = ${result} = a ∧ b`,
  });

  const expected = a & b;
  const correct = result === expected;

  return {
    a, b, result, expected, correct,
    steps,
    transcript: {
      pk0_h: pk0.h.toString(16),
      pk1_h: pk1.h.toString(16),
      C0_c1: C0.c1.toString(16),
      C0_c2: C0.c2.toString(16),
      C1_c1: C1.c1.toString(16),
      C1_c2: C1.c2.toString(16),
    },
    privacy: {
      alice: `Alice sees (pk₀, pk₁) — both look indistinguishable. She learns nothing about b.`,
      bob: `Bob receives m_${b} = ${result}. He cannot decrypt C_${1 - b}. Learns nothing about a beyond a ∧ b = ${result}.`,
    },
  };
}

/* ═══ Task 2 — Secure XOR (Free) ═════════════════════════ */

/**
 * Secure XOR(a, b) using additive secret sharing over Z₂.
 * No OT calls needed — zero cost.
 *
 * 1. Alice samples random r ← {0, 1}
 * 2. Alice sends r to Bob
 * 3. Alice's share: s_A = a ⊕ r
 * 4. Bob's share: s_B = b ⊕ r
 * 5. Output = s_A ⊕ s_B = (a ⊕ r) ⊕ (b ⊕ r) = a ⊕ b
 */
export function secureXOR(a, b) {
  a = Number(a);
  b = Number(b);

  const r = Math.random() < 0.5 ? 0 : 1;
  const s_A = a ^ r;
  const s_B = b ^ r;
  const result = s_A ^ s_B;
  const expected = a ^ b;

  return {
    a, b, r, s_A, s_B, result, expected,
    correct: result === expected,
    steps: [
      { step: 1, actor: 'Alice', action: `Samples random r = ${r}` },
      { step: 2, actor: 'Alice', action: `Sends r = ${r} to Bob` },
      { step: 3, actor: 'Alice', action: `Computes share s_A = a ⊕ r = ${a} ⊕ ${r} = ${s_A}` },
      { step: 4, actor: 'Bob', action: `Computes share s_B = b ⊕ r = ${b} ⊕ ${r} = ${s_B}` },
      { step: 5, actor: 'Both', action: `Output = s_A ⊕ s_B = ${s_A} ⊕ ${s_B} = ${result}` },
    ],
    privacy: {
      alice: `Alice sends only r (random). Bob sees r but cannot determine a from s_A alone.`,
      bob: `Bob's actual bit b is never transmitted. Alice only sees r (which she generated).`,
    },
  };
}

/* ═══ Task 3 — NOT Gate (Free) ═══════════════════════════ */

/**
 * Secure NOT(a): Alice locally flips her share.
 * No communication, no OT.
 */
export function secureNOT(a) {
  a = Number(a);
  const result = 1 ^ a;
  return {
    a, result,
    correct: result === (a === 0 ? 1 : 0),
    steps: [
      { step: 1, actor: 'Alice', action: `Flips: NOT(${a}) = 1 ⊕ ${a} = ${result}` },
    ],
  };
}

/* ═══ Task 5 — Truth Table Test ══════════════════════════ */

/**
 * Run all 4 combinations for AND and XOR, 50 trials each.
 */
export function truthTableTest(trialsPerCombo = 10) {
  const combos = [
    { a: 0, b: 0 },
    { a: 0, b: 1 },
    { a: 1, b: 0 },
    { a: 1, b: 1 },
  ];

  const andResults = [];
  const xorResults = [];

  for (const { a, b } of combos) {
    let andPassed = 0;
    let xorPassed = 0;
    for (let i = 0; i < trialsPerCombo; i++) {
      const andR = secureAND(a, b);
      if (andR.correct) andPassed++;
      const xorR = secureXOR(a, b);
      if (xorR.correct) xorPassed++;
    }
    andResults.push({ a, b, expected: a & b, passed: andPassed, total: trialsPerCombo });
    xorResults.push({ a, b, expected: a ^ b, passed: xorPassed, total: trialsPerCombo });
  }

  const totalAnd = andResults.reduce((s, r) => s + r.passed, 0);
  const totalXor = xorResults.reduce((s, r) => s + r.passed, 0);
  const totalTrials = combos.length * trialsPerCombo;

  return {
    and: andResults,
    xor: xorResults,
    totalAndPassed: totalAnd,
    totalXorPassed: totalXor,
    totalTrials,
    allPassed: totalAnd === totalTrials && totalXor === totalTrials,
    note: totalAnd === totalTrials && totalXor === totalTrials
      ? `✅ All ${totalTrials} AND + ${totalTrials} XOR trials passed.`
      : `❌ Some trials failed: AND ${totalAnd}/${totalTrials}, XOR ${totalXor}/${totalTrials}.`,
  };
}
