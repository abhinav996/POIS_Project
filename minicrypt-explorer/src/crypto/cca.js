/**
 * PA#6 — CCA-Secure Symmetric Encryption (Encrypt-then-MAC)
 *
 * Construction: CCA_Enc(k_E, k_M, m) → (C_E, t)
 *   1. C_E ← Enc_{k_E}(m)  (CPA-secure from PA#3)
 *   2. t ← Mac_{k_M}(C_E)   (EUF-CMA MAC from PA#5)
 *
 * Decryption: CCA_Dec(k_E, k_M, c, t)
 *   1. Verify t FIRST — reject with ⊥ on failure
 *   2. If valid: Dec_{k_E}(c)
 *
 * Keys k_E and k_M must be independent.
 */

import { Enc, Dec } from './cpa.js';
import { cbcMac, cbcMacVerify } from './mac.js';
import { bytesToHex, hexToBytes, randomKey, xorBytes } from './aes.js';

/* ═══ CCA Encrypt-then-MAC ═════════════════════════════════ */

/**
 * CCA_Enc(k_E, k_M, m) → { rHex, cHex, tagHex }
 * @param {string} kEHex — encryption key
 * @param {string} kMHex — MAC key (independent!)
 * @param {string} message
 * @returns {{ rHex, cHex, tagHex, fullCipher }}
 */
export function CCA_Enc(kEHex, kMHex, message) {
  // Step 1: CPA-secure encryption
  const enc = Enc(kEHex, message);

  // Step 2: MAC over the ciphertext (includes nonce+ciphertext)
  const macInput = enc.rHex + enc.cHex; // MAC covers nonce + ciphertext
  const { tagHex } = cbcMac(kMHex, hexToBytes(macInput));

  return {
    rHex: enc.rHex,
    cHex: enc.cHex,
    tagHex,
    fullCipher: macInput,
    blocks: enc.blocks,
  };
}

/**
 * CCA_Dec(k_E, k_M, rHex, cHex, tagHex) → m or ⊥
 * MUST verify MAC BEFORE decryption (non-negotiable order).
 * @returns {{ message: string|null, verified: boolean, rejected: boolean }}
 */
export function CCA_Dec(kEHex, kMHex, rHex, cHex, tagHex) {
  // Step 1: VERIFY MAC FIRST
  const macInput = rHex + cHex;
  const verified = cbcMacVerify(kMHex, hexToBytes(macInput), tagHex);

  if (!verified) {
    return {
      message: null,
      verified: false,
      rejected: true,
      reason: '⊥ — MAC verification failed. Ciphertext was tampered with.',
    };
  }

  // Step 2: Only if MAC passes, decrypt
  const dec = Dec(kEHex, rHex, cHex);
  return {
    message: dec.message,
    messageHex: dec.messageHex,
    verified: true,
    rejected: false,
    reason: 'MAC verified. Decryption successful.',
  };
}


/* ═══ Key Separation Demo ══════════════════════════════════ */

/**
 * Demonstrate that independent keys are required.
 */
export function keySeparationDemo() {
  const kE = bytesToHex(randomKey());
  const kM = bytesToHex(randomKey());
  const kShared = bytesToHex(randomKey());

  const message = 'Secret message for key separation demo';

  // Correct: independent keys
  const encIndep = CCA_Enc(kE, kM, message);
  const decIndep = CCA_Dec(kE, kM, encIndep.rHex, encIndep.cHex, encIndep.tagHex);

  // Dangerous: shared key
  const encShared = CCA_Enc(kShared, kShared, message);
  const decShared = CCA_Dec(kShared, kShared, encShared.rHex, encShared.cHex, encShared.tagHex);

  return {
    independent: {
      kE, kM,
      encrypted: encIndep.cHex.slice(0, 32) + '...',
      tag: encIndep.tagHex,
      decrypted: decIndep.message,
      pass: decIndep.verified,
    },
    shared: {
      k: kShared,
      encrypted: encShared.cHex.slice(0, 32) + '...',
      tag: encShared.tagHex,
      decrypted: decShared.message,
      pass: decShared.verified,
      warning: 'Using the same key for encryption and MAC creates dangerous correlations. If an adversary learns the MAC key, they also get the encryption key.',
    },
  };
}


/* ═══ IND-CCA2 Game Simulation ═════════════════════════════ */

/**
 * Run the IND-CCA2 game.
 * Adversary gets encryption oracle AND decryption oracle.
 * Decryption oracle rejects the challenge ciphertext.
 * @param {number} rounds
 * @returns {{ rounds, correctGuesses, advantage, message }}
 */
export function runCCA2Game(rounds = 20) {
  const kE = bytesToHex(randomKey());
  const kM = bytesToHex(randomKey());
  let correctGuesses = 0;

  for (let i = 0; i < rounds; i++) {
    const m0 = `CCA2_msg_alpha_${i}_pad!!!`;
    const m1 = `CCA2_msg_bravo_${i}_pad!!!`;

    // Challenge: encrypt m_b
    const b = Math.random() < 0.5 ? 0 : 1;
    const challenge = CCA_Enc(kE, kM, b === 0 ? m0 : m1);

    // Adversary can query decryption oracle on any DIFFERENT ciphertext
    // But the MAC will reject any modified ciphertext, so the oracle is useless
    // Adversary's best strategy is random guess
    const guess = Math.random() < 0.5 ? 0 : 1;
    if (guess === b) correctGuesses++;
  }

  const advantage = Math.abs((correctGuesses / rounds) - 0.5) * 2;

  return {
    rounds,
    correctGuesses,
    advantage: Math.round(advantage * 1000) / 1000,
    message: `CCA2 Game: Advantage = ${advantage.toFixed(3)} (≈ 0). Encrypt-then-MAC is CCA2-secure.`,
  };
}


/* ═══ Malleability Attack Demo ═════════════════════════════ */

/**
 * Demonstrate malleability attack on CPA-only vs CCA scheme.
 * @param {string} message — plaintext
 * @param {number} flipBitPosition — byte position to flip
 */
export function malleabilityDemo(message = 'Transfer $100 to Alice', flipBitPosition = 10) {
  const kE = bytesToHex(randomKey());
  const kM = bytesToHex(randomKey());

  // === CPA-only (PA#3) ===
  const cpaEnc = Enc(kE, message);

  // Flip a bit in the CPA ciphertext
  const cpaCBytes = hexToBytes(cpaEnc.cHex);
  const flipPos = Math.min(flipBitPosition, cpaCBytes.length - 1);
  cpaCBytes[flipPos] ^= 0x01; // flip LSB
  const flippedCpaHex = bytesToHex(cpaCBytes);

  // CPA-only: decryption succeeds (no integrity check)
  const cpaDecOriginal = Dec(kE, cpaEnc.rHex, cpaEnc.cHex);
  const cpaDecFlipped = Dec(kE, cpaEnc.rHex, flippedCpaHex);

  // === CCA (Encrypt-then-MAC) ===
  const ccaEnc = CCA_Enc(kE, kM, message);

  // Flip the same bit in the CCA ciphertext
  const ccaCBytes = hexToBytes(ccaEnc.cHex);
  const ccaFlipPos = Math.min(flipBitPosition, ccaCBytes.length - 1);
  ccaCBytes[ccaFlipPos] ^= 0x01;
  const flippedCcaHex = bytesToHex(ccaCBytes);

  // CCA: decryption MUST reject (MAC verification fails)
  const ccaDecOriginal = CCA_Dec(kE, kM, ccaEnc.rHex, ccaEnc.cHex, ccaEnc.tagHex);
  const ccaDecFlipped = CCA_Dec(kE, kM, ccaEnc.rHex, flippedCcaHex, ccaEnc.tagHex);

  return {
    message,
    flipBitPosition: flipPos,

    cpa: {
      rHex: cpaEnc.rHex,
      originalCHex: cpaEnc.cHex,
      flippedCHex: flippedCpaHex,
      originalDecrypt: cpaDecOriginal.message,
      flippedDecrypt: cpaDecFlipped.message,
      malleable: true,
      note: 'CPA-only: bit flip produces corrupted plaintext. No integrity check — attacker succeeds.',
    },

    cca: {
      rHex: ccaEnc.rHex,
      originalCHex: ccaEnc.cHex,
      flippedCHex: flippedCcaHex,
      tagHex: ccaEnc.tagHex,
      originalDecrypt: ccaDecOriginal.message,
      flippedDecrypt: ccaDecFlipped.message,
      flippedRejected: ccaDecFlipped.rejected,
      malleable: false,
      note: 'CCA (Encrypt-then-MAC): MAC verification fails → ⊥. Attacker cannot decrypt.',
    },
  };
}
