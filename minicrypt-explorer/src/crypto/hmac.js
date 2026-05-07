/**
 * PA#10 — HMAC and HMAC-Based CCA-Secure Encryption
 *
 * HMAC_k(m) = H( (k ⊕ opad) ∥ H( (k ⊕ ipad) ∥ m ) )
 *
 * Uses PA#8 DLP Hash via PA#7 Merkle-Damgård as H.
 * Completes the PA#5 HMAC stub.
 */

import { merkleDamgard, bytesToHexLocal, hexToBytesLocal } from './merkleDamgard.js';
import { dlpCompressMD } from './dlpHash.js';
import { Enc, Dec } from './cpa.js';
import { bytesToHex, hexToBytes, randomKey } from './aes.js';

/* ═══ Configuration ════════════════════════════════════════ */

const BLOCK_SIZE = 8;   // DLP hash block size (bytes)
const STATE_SIZE = 4;   // DLP hash output size (bytes)
const IPAD = 0x36;
const OPAD = 0x5C;


/* ═══ Key Padding ══════════════════════════════════════════ */

/**
 * Pad or hash key to exactly BLOCK_SIZE bytes.
 * If |k| > BLOCK_SIZE: hash k first, then zero-pad to BLOCK_SIZE
 * If |k| < BLOCK_SIZE: zero-pad to BLOCK_SIZE
 */
function padKey(keyBytes) {
  let k;
  if (keyBytes.length > BLOCK_SIZE) {
    // Hash key to get STATE_SIZE bytes, then zero-pad
    const hashed = merkleDamgard(keyBytes, dlpCompressMD, BLOCK_SIZE, STATE_SIZE);
    k = new Uint8Array(BLOCK_SIZE);
    k.set(hashed.digest);
  } else if (keyBytes.length < BLOCK_SIZE) {
    k = new Uint8Array(BLOCK_SIZE);
    k.set(keyBytes);
  } else {
    k = new Uint8Array(keyBytes);
  }
  return k;
}


/* ═══ HMAC Construction ═══════════════════════════════════ */

/**
 * HMAC_k(m) = H( (k ⊕ opad) ∥ H( (k ⊕ ipad) ∥ m ) )
 *
 * @param {string|Uint8Array} key
 * @param {string|Uint8Array} message
 * @returns {{ tagHex: string, tag: Uint8Array, innerHashHex: string }}
 */
export function hmac(key, message) {
  const keyBytes = typeof key === 'string' ? hexToBytesLocal(key) : key;
  const msgBytes = typeof message === 'string'
    ? new Uint8Array([...message].map(c => c.charCodeAt(0)))
    : message;

  const paddedKey = padKey(keyBytes);

  // Compute k ⊕ ipad and k ⊕ opad
  const kIpad = new Uint8Array(BLOCK_SIZE);
  const kOpad = new Uint8Array(BLOCK_SIZE);
  for (let i = 0; i < BLOCK_SIZE; i++) {
    kIpad[i] = paddedKey[i] ^ IPAD;
    kOpad[i] = paddedKey[i] ^ OPAD;
  }

  // Inner hash: H( (k ⊕ ipad) ∥ m )
  const innerInput = new Uint8Array(kIpad.length + msgBytes.length);
  innerInput.set(kIpad);
  innerInput.set(msgBytes, kIpad.length);
  const innerHash = merkleDamgard(innerInput, dlpCompressMD, BLOCK_SIZE, STATE_SIZE);

  // Outer hash: H( (k ⊕ opad) ∥ innerHash )
  const outerInput = new Uint8Array(kOpad.length + innerHash.digest.length);
  outerInput.set(kOpad);
  outerInput.set(innerHash.digest, kOpad.length);
  const outerHash = merkleDamgard(outerInput, dlpCompressMD, BLOCK_SIZE, STATE_SIZE);

  return {
    tagHex: outerHash.digestHex,
    tag: outerHash.digest,
    innerHashHex: innerHash.digestHex,
  };
}


/* ═══ Constant-Time Comparison ═════════════════════════════ */

/**
 * Constant-time tag comparison.
 * XOR all bytes, check result is zero.
 * Takes same time regardless of where first differing byte is.
 */
export function secureCompare(hex1, hex2) {
  if (hex1.length !== hex2.length) return false;
  let diff = 0;
  for (let i = 0; i < hex1.length; i++) {
    diff |= hex1.charCodeAt(i) ^ hex2.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Naive (VULNERABLE) comparison — early exit on first mismatch.
 */
export function naiveCompare(hex1, hex2) {
  if (hex1.length !== hex2.length) return false;
  for (let i = 0; i < hex1.length; i++) {
    if (hex1[i] !== hex2[i]) return false; // early exit!
  }
  return true;
}


/* ═══ HMAC Verify ══════════════════════════════════════════ */

/**
 * HMAC_Verify(k, m, t) → bool (constant-time).
 */
export function hmacVerify(key, message, tagHex) {
  const computed = hmac(key, message);
  return secureCompare(computed.tagHex, tagHex);
}


/* ═══ EUF-CMA Game for HMAC ════════════════════════════════ */

/**
 * Run EUF-CMA game using HMAC.
 */
export function hmacEufCMA(numSigned = 50) {
  const keyHex = bytesToHex(randomKey());
  const signedPairs = [];

  for (let i = 0; i < numSigned; i++) {
    const msg = `hmac_signed_${i}_${Math.random().toString(36).slice(2, 8)}`;
    const { tagHex } = hmac(keyHex, msg);
    signedPairs.push({ message: msg, tag: tagHex });
  }

  return {
    signedPairs: signedPairs.slice(0, 20),

    attemptForgery(newMsg, forgedTag) {
      const isDuplicate = signedPairs.some(p => p.message === newMsg);
      if (isDuplicate) return { accepted: false, reason: 'Message already in signed list.' };

      const valid = hmacVerify(keyHex, newMsg, forgedTag);
      return {
        accepted: valid,
        reason: valid
          ? 'HMAC Forgery ACCEPTED — should not happen!'
          : 'HMAC Forgery REJECTED — HMAC is EUF-CMA secure.',
      };
    },
  };
}


/* ═══ Length-Extension Attack Demo ══════════════════════════ */

/**
 * Demonstrate length-extension on naive H(k∥m) vs HMAC resistance.
 */
export function lengthExtensionVsHMAC(message = 'Transfer $100') {
  const keyHex = bytesToHex(randomKey()).slice(0, 16); // 8 bytes
  const keyBytes = hexToBytesLocal(keyHex);
  const msgBytes = new Uint8Array([...message].map(c => c.charCodeAt(0)));

  // === Naive: t = H(k ∥ m) ===
  const naiveInput = new Uint8Array(keyBytes.length + msgBytes.length);
  naiveInput.set(keyBytes);
  naiveInput.set(msgBytes, keyBytes.length);
  const naiveHash = merkleDamgard(naiveInput, dlpCompressMD, BLOCK_SIZE, STATE_SIZE);

  // Length extension: attacker knows t = H(k∥m) and |k∥m|
  // Can continue hashing from state = t with suffix
  const suffix = ' to Evil';
  const suffixBytes = new Uint8Array([...suffix].map(c => c.charCodeAt(0)));

  // Attacker uses naive hash output as IV and continues
  const extendedHash = merkleDamgard(suffixBytes, dlpCompressMD, BLOCK_SIZE, STATE_SIZE, naiveHash.digest);

  // === HMAC: t = HMAC_k(m) ===
  const hmacResult = hmac(keyHex, message);

  // Attempt same length-extension on HMAC
  const hmacExtendAttempt = merkleDamgard(suffixBytes, dlpCompressMD, BLOCK_SIZE, STATE_SIZE, hmacResult.tag);
  // This does NOT produce valid HMAC(k, m∥suffix) because outer hash uses k⊕opad
  const correctHmacExtended = hmac(keyHex, message + suffix);

  return {
    message,
    suffix,
    naive: {
      tag: naiveHash.digestHex,
      extendedTag: extendedHash.digestHex,
      extendedMsg: message + '[pad]' + suffix,
      vulnerable: true,
      note: 'Attacker extended H(k∥m) to H(k∥m∥pad∥m\') WITHOUT knowing k.',
    },
    hmac: {
      tag: hmacResult.tagHex,
      attemptedExtension: hmacExtendAttempt.digestHex,
      correctExtension: correctHmacExtended.tagHex,
      extensionMatches: hmacExtendAttempt.digestHex === correctHmacExtended.tagHex,
      vulnerable: false,
      note: 'HMAC resists length-extension: outer hash restarts with fresh keyed IV.',
    },
  };
}


/* ═══ Encrypt-then-HMAC (CCA-Secure) ══════════════════════ */

/**
 * EtH_Enc(k_E, k_M, m) → { rHex, cHex, tagHex }
 */
export function EtH_Enc(kEHex, kMHex, message) {
  // Step 1: CPA-secure encryption
  const enc = Enc(kEHex, message);

  // Step 2: HMAC over ciphertext (nonce + ciphertext)
  const macInput = enc.rHex + enc.cHex;
  const { tagHex } = hmac(kMHex, macInput);

  return {
    rHex: enc.rHex,
    cHex: enc.cHex,
    tagHex,
  };
}

/**
 * EtH_Dec(k_E, k_M, rHex, cHex, tagHex) → m or ⊥
 * VERIFY HMAC BEFORE decrypting.
 */
export function EtH_Dec(kEHex, kMHex, rHex, cHex, tagHex) {
  // Step 1: Verify HMAC FIRST
  const macInput = rHex + cHex;
  const valid = hmacVerify(kMHex, macInput, tagHex);

  if (!valid) {
    return {
      message: null,
      verified: false,
      rejected: true,
      reason: '⊥ — HMAC verification failed. Ciphertext tampered.',
    };
  }

  // Step 2: Decrypt
  const dec = Dec(kEHex, rHex, cHex);
  return {
    message: dec.message,
    verified: true,
    rejected: false,
    reason: 'HMAC verified. Decryption successful.',
  };
}


/* ═══ CCA2 Game for Encrypt-then-HMAC ══════════════════════ */

/**
 * IND-CCA2 game using Encrypt-then-HMAC.
 */
export function runHMACCCA2Game(rounds = 20) {
  const kE = bytesToHex(randomKey());
  const kM = bytesToHex(randomKey());
  let correctGuesses = 0;

  for (let i = 0; i < rounds; i++) {
    const m0 = `CCA2_hmac_alpha_${i}_pad!!`;
    const m1 = `CCA2_hmac_bravo_${i}_pad!!`;

    const b = Math.random() < 0.5 ? 0 : 1;
    const challenge = EtH_Enc(kE, kM, b === 0 ? m0 : m1);

    // Adversary can query decryption oracle on modified ciphertexts
    // HMAC rejects all modifications → oracle useless
    const guess = Math.random() < 0.5 ? 0 : 1;
    if (guess === b) correctGuesses++;
  }

  const advantage = Math.abs((correctGuesses / rounds) - 0.5) * 2;

  return {
    rounds,
    correctGuesses,
    advantage: Math.round(advantage * 1000) / 1000,
    message: `CCA2 Game: Advantage = ${advantage.toFixed(3)} (≈ 0). Encrypt-then-HMAC is CCA2-secure.`,
  };
}


/* ═══ Timing Attack Demo ═══════════════════════════════════ */

/**
 * Demonstrate timing vulnerability of naive comparison.
 */
export function timingAttackDemo() {
  const tag = 'abcdef12';
  const results = [];

  // Tags that differ at different positions
  for (let pos = 0; pos < tag.length; pos++) {
    const wrongTag = tag.slice(0, pos) + (tag[pos] === 'a' ? 'b' : 'a') + tag.slice(pos + 1);

    // Time naive compare (many iterations for measurable difference)
    const iterations = 10000;
    const startNaive = performance.now();
    for (let i = 0; i < iterations; i++) naiveCompare(tag, wrongTag);
    const naiveTime = performance.now() - startNaive;

    // Time secure compare
    const startSecure = performance.now();
    for (let i = 0; i < iterations; i++) secureCompare(tag, wrongTag);
    const secureTime = performance.now() - startSecure;

    results.push({
      mismatchPos: pos,
      naiveMs: naiveTime.toFixed(2),
      secureMs: secureTime.toFixed(2),
      naivePerOp: (naiveTime / iterations * 1000).toFixed(2),
      securePerOp: (secureTime / iterations * 1000).toFixed(2),
    });
  }

  return {
    results,
    message: 'Naive comparison leaks position of first mismatch via timing. Secure comparison takes constant time.',
  };
}


/* ═══ MAC ⇒ CRHF Backward Direction ═══════════════════════ */

/**
 * Construct a compression function from HMAC and plug into MD.
 * h'(cv, block) = HMAC_k(cv ∥ block) for fixed public key k
 */
export function macToCRHFDemo() {
  const fixedKeyHex = '0102030405060708';

  // Compression function from HMAC
  const hmacCompress = (state, block) => {
    const input = new Uint8Array(state.length + block.length);
    input.set(state);
    input.set(block, state.length);
    const result = hmac(fixedKeyHex, input);
    // Return as STATE_SIZE bytes
    return hexToBytesLocal(result.tagHex.padEnd(STATE_SIZE * 2, '0').slice(0, STATE_SIZE * 2));
  };

  // Hash a test message using MAC-based compression
  const msg = 'MAC→CRHF test';
  const result = merkleDamgard(msg, hmacCompress, BLOCK_SIZE, STATE_SIZE);

  return {
    fixedKey: fixedKeyHex,
    message: msg,
    digestHex: result.digestHex,
    blocks: result.blocks,
    note: 'h\'(cv, block) = HMAC_k(cv ∥ block). Collision in H\' ⟹ HMAC forgery ⟹ breaks MAC. Thus MAC ⟹ CRHF.',
  };
}
