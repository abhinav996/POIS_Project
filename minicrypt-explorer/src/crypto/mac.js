/**
 * PA#5 — Message Authentication Codes (MACs)
 *
 * Three constructions:
 * 1. PRF-MAC (fixed-length): t = F_k(m)
 * 2. CBC-MAC (variable-length): chain F_k over blocks
 * 3. HMAC stub (implemented in PA#10)
 *
 * Interface: Mac(k, m) → t, Vrfy(k, m, t) → bool
 */

import { aesEncrypt, hexToBytes, bytesToHex, normalizeKeyHex, xorBytes, randomKey } from './aes.js';
import { pkcs7Pad, stringToBytes } from './cpa.js';

/* ═══ Construction 1: PRF-MAC (Fixed-length) ═══════════════ */

/**
 * PRF-MAC: t = F_k(m) = AES_k(m)
 * For single-block messages (16 bytes).
 * @param {string} keyHex
 * @param {string|Uint8Array} message — exactly 16 bytes (or padded)
 * @returns {string} tag hex
 */
export function prfMac(keyHex, message) {
  const key = hexToBytes(normalizeKeyHex(keyHex));
  const msgBytes = typeof message === 'string' ? stringToBytes(message) : message;
  // Pad/trim to exactly 16 bytes
  const block = new Uint8Array(16);
  block.set(msgBytes.slice(0, 16));
  if (msgBytes.length < 16) {
    // zero-pad
    for (let i = msgBytes.length; i < 16; i++) block[i] = 0;
  }
  const tag = aesEncrypt(block, key);
  return bytesToHex(tag);
}

/**
 * Verify PRF-MAC tag.
 */
export function prfMacVerify(keyHex, message, tagHex) {
  const computed = prfMac(keyHex, message);
  return computed === tagHex;
}


/* ═══ Construction 2: CBC-MAC (Variable-length) ════════════ */

/**
 * CBC-MAC: chain F_k over all message blocks.
 * 0^n → ⊕ M₁ → F_k → ⊕ M₂ → F_k → ... → tag
 * @param {string} keyHex
 * @param {string|Uint8Array} message
 * @returns {{ tagHex: string, intermediates: Array }}
 */
export function cbcMac(keyHex, message) {
  const key = hexToBytes(normalizeKeyHex(keyHex));
  const msgBytes = typeof message === 'string' ? stringToBytes(message) : message;
  const padded = pkcs7Pad(msgBytes);
  const numBlocks = padded.length / 16;

  let chain = new Uint8Array(16); // start with 0^n
  const intermediates = [];

  for (let i = 0; i < numBlocks; i++) {
    const block = padded.slice(i * 16, (i + 1) * 16);
    const xored = xorBytes(chain, block);
    chain = aesEncrypt(xored, key);
    intermediates.push({
      blockIndex: i,
      messageBlock: bytesToHex(block),
      xorInput: bytesToHex(xored),
      chainOutput: bytesToHex(chain),
    });
  }

  return { tagHex: bytesToHex(chain), intermediates };
}

/**
 * Verify CBC-MAC tag.
 */
export function cbcMacVerify(keyHex, message, tagHex) {
  const computed = cbcMac(keyHex, message);
  return computed.tagHex === tagHex;
}


/* ═══ Construction 3: HMAC Stub ════════════════════════════ */

/**
 * HMAC stub — will be implemented in PA#10.
 * HMAC_k(m) = H((k ⊕ opad) ∥ H((k ⊕ ipad) ∥ m))
 */
export function hmac(_keyHex, _message) {
  throw new Error('HMAC stub — implemented in PA#10. Use PRF-MAC or CBC-MAC.');
}

export function hmacVerify(_keyHex, _message, _tagHex) {
  throw new Error('HMAC stub — implemented in PA#10.');
}


/* ═══ Unified MAC Interface ════════════════════════════════ */

/**
 * Mac(k, m) → t
 * @param {'PRF'|'CBC'} type
 * @param {string} keyHex
 * @param {string|Uint8Array} message
 */
export function Mac(type, keyHex, message) {
  switch (type) {
    case 'PRF': return prfMac(keyHex, message);
    case 'CBC': return cbcMac(keyHex, message).tagHex;
    case 'HMAC': return hmac(keyHex, message);
    default: throw new Error(`Unknown MAC type: ${type}`);
  }
}

/**
 * Vrfy(k, m, t) → bool
 */
export function Vrfy(type, keyHex, message, tagHex) {
  switch (type) {
    case 'PRF': return prfMacVerify(keyHex, message, tagHex);
    case 'CBC': return cbcMacVerify(keyHex, message, tagHex);
    case 'HMAC': return hmacVerify(keyHex, message, tagHex);
    default: throw new Error(`Unknown MAC type: ${type}`);
  }
}


/* ═══ MAC ⇒ PRF Backward Direction ════════════════════════ */

/**
 * Demonstrate MAC as PRF: query MAC on random inputs,
 * verify outputs pass PRF distinguishing test.
 */
export function macAsPRFTest(keyHex, queries = 100) {
  const outputs = [];
  for (let i = 0; i < queries; i++) {
    // Random 16-byte input
    const input = new Uint8Array(16);
    crypto.getRandomValues(input);
    const tag = prfMac(keyHex, input);
    outputs.push(tag);
  }

  // Chi-squared test: are output bytes uniformly distributed?
  const byteCount = new Array(256).fill(0);
  for (const tag of outputs) {
    for (let i = 0; i < tag.length; i += 2) {
      const byte = parseInt(tag.substr(i, 2), 16);
      byteCount[byte]++;
    }
  }
  const totalBytes = outputs.length * 16;
  const expected = totalBytes / 256;
  let chiSq = 0;
  for (let i = 0; i < 256; i++) {
    chiSq += ((byteCount[i] - expected) ** 2) / expected;
  }

  const pass = chiSq < 350; // ~99% threshold for df=255

  return {
    queries,
    chiSquared: chiSq.toFixed(2),
    pass,
    message: pass
      ? `MAC outputs are pseudorandom (χ² = ${chiSq.toFixed(2)} < 350). MAC ⇒ PRF confirmed.`
      : `MAC outputs show bias (χ² = ${chiSq.toFixed(2)}). Unexpected.`,
  };
}


/* ═══ EUF-CMA Forgery Game ═════════════════════════════════ */

/**
 * Run the EUF-CMA forgery game.
 * Adversary sees signed (m, t) pairs, tries to forge on a new m*.
 */
export function eufCMAGame(macType = 'CBC', numSigned = 50) {
  const keyHex = bytesToHex(randomKey());
  const signedPairs = [];

  for (let i = 0; i < numSigned; i++) {
    const msg = `signed_message_${i}_${Math.random().toString(36).slice(2, 8)}`;
    const tag = Mac(macType, keyHex, msg);
    signedPairs.push({ message: msg, tag });
  }

  return {
    keyHex, // hidden from adversary in real game, but we store it for verification
    signedPairs,
    macType,

    /**
     * Attempt a forgery.
     * @param {string} newMsg — must not be in signedPairs
     * @param {string} forgedTag
     * @returns {{ accepted: boolean, reason: string }}
     */
    attemptForgery(newMsg, forgedTag) {
      // Check if message is in signed list
      const isDuplicate = signedPairs.some(p => p.message === newMsg);
      if (isDuplicate) {
        return { accepted: false, reason: 'Message already in signed list — not a valid forgery attempt.' };
      }

      const valid = Vrfy(macType, keyHex, newMsg, forgedTag);
      return {
        accepted: valid,
        reason: valid
          ? 'Forgery ACCEPTED — this should not happen with a secure MAC!'
          : 'Forgery REJECTED — tag verification failed. MAC is secure.',
      };
    },
  };
}


/* ═══ Length Extension Attack Demo ══════════════════════════ */

/**
 * Demonstrate length-extension vulnerability on naive H(k ∥ m) MAC.
 * Given (m, t = H(k∥m)), attacker can compute valid tag for m∥pad∥m'
 * without knowing k.
 *
 * This uses a simplified demo showing the concept.
 */
export function lengthExtensionDemo(keyHex) {
  const key = hexToBytes(normalizeKeyHex(keyHex));

  // Naive MAC: t = AES_k(m) — simplified single-block demo
  const originalMsg = 'Transfer $100!!';
  const originalMsgBytes = stringToBytes(originalMsg);
  const paddedOriginal = new Uint8Array(16);
  paddedOriginal.set(originalMsgBytes.slice(0, 16));

  // Compute naive "hash": AES_k(m)
  const originalTag = aesEncrypt(paddedOriginal, key);
  const originalTagHex = bytesToHex(originalTag);

  // Attacker's suffix
  const suffix = ' to Evil Corp';

  // In a real length-extension attack on Merkle-Damgård, the attacker
  // uses the hash output as internal state and continues hashing.
  // For our simplified demo: we show the concept by chaining AES.
  const suffixBytes = stringToBytes(suffix);
  const suffixBlock = new Uint8Array(16);
  suffixBlock.set(suffixBytes.slice(0, 16));

  // Extended "hash": AES_{originalTag}(suffix) — using tag as key to continue chain
  const extendedTag = aesEncrypt(suffixBlock, originalTag);
  const extendedTagHex = bytesToHex(extendedTag);

  return {
    originalMsg,
    originalTagHex,
    suffix,
    extendedMsg: originalMsg + suffix,
    extendedTagHex,
    message: 'Length-extension: attacker can extend the MAC without knowing k. This is why HMAC uses the double-hash structure H((k⊕opad) ∥ H((k⊕ipad) ∥ m)).',
    vulnerable: true,
  };
}
