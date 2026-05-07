/**
 * PA#17 — CCA-Secure Public-Key Cryptosystem
 *
 * Signcryption / Encrypt-then-Sign paradigm:
 *   Enc: C_E ← ElGamal(pk_enc, m), σ ← Sign(sk_sign, C_E)
 *   Dec: Verify σ FIRST → if invalid ⊥, else ElGamal_Dec(sk_enc, C_E)
 *
 * Dependencies:
 *   PA#16 (ElGamal) → PA#11 (DH group) → PA#13 (Miller-Rabin)
 *   PA#15 (Digital Signatures) → PA#12 (RSA) → PA#13 (Miller-Rabin)
 *
 * No library substitutions at any layer.
 */

import {
  elgamalKeygen, elgamalEnc, elgamalDec,
  msgToGroupElement, groupElementToMsg,
  malleabilityAttack,
} from './elgamal.js';
import {
  sigKeygen, sign, verify,
} from './signatures.js';

/* ═══ Key Generation ═════════════════════════════════════ */

/**
 * Generate CCA-secure PKC key bundle.
 * Returns both ElGamal (enc) and RSA signature (sign) key pairs.
 */
export function ccaPkcKeygen(sigBits = 128) {
  const encKeys = elgamalKeygen();
  const sigKeys = sigKeygen(sigBits);
  return {
    enc: encKeys,      // { sk, pk }
    sig: sigKeys,      // { vk, sk, keys }
  };
}

/* ═══ Ciphertext Serialization ═══════════════════════════ */

/**
 * Serialize ElGamal ciphertext (c1, c2) to a string for signing.
 */
function serializeCiphertext(c1, c2) {
  return `${c1.toString(16)}|${c2.toString(16)}`;
}

/**
 * Deserialize ciphertext string back to (c1, c2).
 */
function deserializeCiphertext(str) {
  const [c1Hex, c2Hex] = str.split('|');
  return { c1: BigInt('0x' + c1Hex), c2: BigInt('0x' + c2Hex) };
}

/* ═══ Task 1 — Signcrypt (Encrypt-then-Sign) ════════════ */

/**
 * CCA-secure encryption: ElGamal encrypt, then RSA sign the ciphertext.
 *
 * @param {object} pkEnc — ElGamal public key
 * @param {object} skSign — RSA signing key
 * @param {bigint} m — message as group element
 * @returns {{ c1, c2, sigma, ciphertextStr }}
 */
export function ccaEncrypt(pkEnc, skSign, m) {
  // Step 1: ElGamal encrypt
  const { c1, c2, r } = elgamalEnc(pkEnc, m);

  // Step 2: Sign the ciphertext
  const ciphertextStr = serializeCiphertext(c1, c2);
  const { sigma } = sign(skSign, ciphertextStr);

  return { c1, c2, sigma, ciphertextStr, r };
}

/* ═══ Task 2 — Verify-then-Decrypt ══════════════════════ */

/**
 * CCA-secure decryption: verify signature FIRST, then decrypt.
 *
 * @param {bigint} skEnc — ElGamal private key
 * @param {object} vkSign — RSA verification key
 * @param {bigint} c1
 * @param {bigint} c2
 * @param {bigint} sigma
 * @returns {{ m, valid, rejected, reason }}
 */
export function ccaDecrypt(skEnc, vkSign, c1, c2, sigma) {
  // Step 1: VERIFY SIGNATURE FIRST
  const ciphertextStr = serializeCiphertext(c1, c2);
  const verifyResult = verify(vkSign, ciphertextStr, sigma);

  if (!verifyResult.valid) {
    // Signature invalid → return ⊥ immediately, DO NOT decrypt
    return {
      m: null,
      valid: false,
      rejected: true,
      reason: 'Signature invalid — decryption aborted. Output: ⊥',
      verifyDetail: verifyResult,
    };
  }

  // Step 2: Decrypt (only if signature valid)
  const m = elgamalDec(skEnc, c1, c2);

  return {
    m,
    valid: true,
    rejected: false,
    reason: 'Signature valid — decrypted successfully.',
    verifyDetail: verifyResult,
  };
}

/* ═══ Task 3 — CCA2 Game ════════════════════════════════ */

/**
 * IND-CCA2 game: adversary has encryption + decryption oracle.
 * Modified ciphertexts should be rejected (signature fails).
 */
export function cca2Game(keyBundle, trials = 10) {
  const { enc, sig } = keyBundle;
  let rejected = 0;
  let accepted = 0;
  const results = [];

  for (let i = 0; i < trials; i++) {
    const m = BigInt(Math.floor(Math.random() * Number(enc.pk.q - 2n)) + 2);

    // Encrypt honestly
    const { c1, c2, sigma } = ccaEncrypt(enc.pk, sig.sk, m);

    // Adversary modifies c2 (multiply by 2 — malleability attempt)
    const c2Modified = (c2 * 2n) % enc.pk.p;

    // Submit modified ciphertext to decryption oracle
    const decResult = ccaDecrypt(enc.sk, sig.vk, c1, c2Modified, sigma);

    if (decResult.rejected) rejected++;
    else accepted++;

    if (i < 5) {
      results.push({
        trial: i + 1,
        originalM: m.toString(),
        rejected: decResult.rejected,
        reason: decResult.reason,
      });
    }
  }

  return {
    trials,
    rejected,
    accepted,
    results,
    note: accepted === 0
      ? `✅ All ${trials} modified ciphertexts rejected — CCA2 security holds.`
      : `⚠️ ${accepted}/${trials} modified ciphertexts accepted (should be 0).`,
  };
}

/* ═══ Task 4 — Contrast with CPA-Only ═══════════════════ */

/**
 * Side-by-side: plain ElGamal (CPA) vs Encrypt-then-Sign (CCA).
 * Show malleability works on ElGamal but is blocked by signatures.
 */
export function ccaContrastDemo(keyBundle) {
  const { enc, sig } = keyBundle;
  const m = BigInt(Math.floor(Math.random() * Number(enc.pk.q - 2n)) + 2);

  // === LEFT: Plain ElGamal (malleable) ===
  const { c1, c2 } = elgamalEnc(enc.pk, m);
  const c2Tampered = (c2 * 2n) % enc.pk.p;

  // Tampered decryption succeeds (no signature check)
  const decOriginal = elgamalDec(enc.sk, c1, c2);
  const decTampered = elgamalDec(enc.sk, c1, c2Tampered);
  const expected2m = (m * 2n) % enc.pk.p;
  const elgamalExploitWorks = decTampered === expected2m;

  // === RIGHT: Encrypt-then-Sign (CCA-secure) ===
  const ccaResult = ccaEncrypt(enc.pk, sig.sk, m);

  // Tamper with c2
  const ccaC2Tampered = (ccaResult.c2 * 2n) % enc.pk.p;

  // Submit to decryption oracle WITH original sigma
  const ccaDecResult = ccaDecrypt(enc.sk, sig.vk, ccaResult.c1, ccaC2Tampered, ccaResult.sigma);

  // Also verify untampered works
  const ccaDecOriginal = ccaDecrypt(enc.sk, sig.vk, ccaResult.c1, ccaResult.c2, ccaResult.sigma);

  return {
    message: m.toString(),
    elgamal: {
      c1: c1.toString(16),
      c2_original: c2.toString(16),
      c2_tampered: c2Tampered.toString(16),
      dec_original: decOriginal.toString(),
      dec_tampered: decTampered.toString(),
      expected_2m: expected2m.toString(),
      exploit_works: elgamalExploitWorks,
      note: elgamalExploitWorks
        ? '⚠️ CCA exploit: tampered ciphertext decrypts to 2m!'
        : 'Exploit did not produce 2m (unexpected).',
    },
    ccaPkc: {
      c1: ccaResult.c1.toString(16),
      c2_original: ccaResult.c2.toString(16),
      c2_tampered: ccaC2Tampered.toString(16),
      sigma: ccaResult.sigma.toString(16).slice(0, 16) + '...',
      original_decrypts: ccaDecOriginal.valid,
      tampered_rejected: ccaDecResult.rejected,
      tampered_reason: ccaDecResult.reason,
      note: ccaDecResult.rejected
        ? '✅ CCA blocked: signature check rejects tampered ciphertext, plaintext never decrypts.'
        : '⚠️ Tampered ciphertext was accepted (should not happen).',
    },
  };
}

/* ═══ Task 5 — Full Lineage Check ════════════════════════ */

/**
 * Return the full dependency chain string.
 */
export function getLineage() {
  return {
    chain: [
      'PA#17 (CCA-PKC)',
      '  └── PA#15 (Digital Signatures)',
      '  │     └── PA#12 (RSA key generation)',
      '  │           └── PA#13 (Miller-Rabin primality)',
      '  │     └── PA#8 (DLP Hash)',
      '  │           └── PA#7 (Merkle-Damgård)',
      '  └── PA#16 (ElGamal)',
      '        └── PA#11 (DH group parameters)',
      '              └── PA#13 (Miller-Rabin primality)',
    ],
    note: 'No library substitutions at any layer. All cryptographic primitives are hand-implemented.',
  };
}
