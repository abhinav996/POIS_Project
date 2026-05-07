/**
 * PA#3 — CPA-Secure Symmetric Encryption
 *
 * Standard construction: C = ⟨r, F_k(r) ⊕ m⟩
 * Multi-block via counter: F_k(r), F_k(r+1), F_k(r+2), ...
 *
 * Uses PRF from PA#2 (AES-128) as F_k.
 * Interface: Enc(k, m) → (r, c), Dec(k, r, c) → m
 */

import { aesEncrypt, hexToBytes, bytesToHex, normalizeKeyHex, xorBytes, randomKey } from './aes.js';

/* ── Helpers ───────────────────────────────────────────────── */

/** Pad plaintext to 16-byte blocks (PKCS#7) */
function pkcs7Pad(data) {
  const padLen = 16 - (data.length % 16);
  const padded = new Uint8Array(data.length + padLen);
  padded.set(data);
  for (let i = data.length; i < padded.length; i++) padded[i] = padLen;
  return padded;
}

/** Remove PKCS#7 padding */
function pkcs7Unpad(data) {
  if (data.length === 0) return data;
  const padLen = data[data.length - 1];
  if (padLen < 1 || padLen > 16) return data;
  return data.slice(0, data.length - padLen);
}

/** Increment a 16-byte counter block */
function incrementCounter(block) {
  const result = new Uint8Array(block);
  for (let i = 15; i >= 0; i--) {
    result[i]++;
    if (result[i] !== 0) break; // no carry
  }
  return result;
}

/** Convert string to bytes (UTF-8) */
function stringToBytes(str) {
  return new TextEncoder().encode(str);
}

/** Convert bytes to string (UTF-8) */
function bytesToString(bytes) {
  return new TextDecoder().decode(bytes);
}

/** Generate a random 16-byte nonce/IV */
function randomNonce() {
  const nonce = new Uint8Array(16);
  crypto.getRandomValues(nonce);
  return nonce;
}


/* ═══ CPA-Secure Encryption (Single block) ═════════════════ */

/**
 * Encrypt a single block: C = ⟨r, F_k(r) ⊕ m⟩
 * @param {Uint8Array} key — 16 bytes
 * @param {Uint8Array} message — 16 bytes
 * @param {Uint8Array} [fixedR] — optional fixed nonce (for broken variant demo)
 * @returns {{ r: Uint8Array, c: Uint8Array }}
 */
function encryptBlock(key, message, fixedR = null) {
  const r = fixedR || randomNonce();
  const fkr = aesEncrypt(r, key);
  const c = xorBytes(fkr, message);
  return { r, c };
}

/**
 * Decrypt a single block: m = F_k(r) ⊕ c
 * @param {Uint8Array} key — 16 bytes
 * @param {Uint8Array} r — 16 bytes
 * @param {Uint8Array} c — 16 bytes
 * @returns {Uint8Array} — 16-byte plaintext
 */
function decryptBlock(key, r, c) {
  const fkr = aesEncrypt(r, key);
  return xorBytes(fkr, c);
}


/* ═══ Multi-block CPA Encryption (Counter Extension) ═══════ */

/**
 * Encrypt arbitrary-length message using counter-mode PRF.
 * C = ⟨r, F_k(r)⊕M₁ ∥ F_k(r+1)⊕M₂ ∥ ...⟩
 *
 * @param {string} keyHex — 32 hex chars
 * @param {string|Uint8Array} message — plaintext (string or bytes)
 * @param {object} [opts] — { reuseNonce: Uint8Array } for broken variant
 * @returns {{ rHex: string, cHex: string, r: Uint8Array, c: Uint8Array, blocks: number }}
 */
export function Enc(keyHex, message, opts = {}) {
  const key = hexToBytes(normalizeKeyHex(keyHex));
  const msgBytes = typeof message === 'string' ? stringToBytes(message) : message;
  const padded = pkcs7Pad(msgBytes);
  const numBlocks = padded.length / 16;

  const r = opts.reuseNonce || randomNonce();
  const cipherBlocks = [];

  let counter = new Uint8Array(r);
  for (let i = 0; i < numBlocks; i++) {
    const block = padded.slice(i * 16, (i + 1) * 16);
    const keystream = aesEncrypt(counter, key);
    cipherBlocks.push(xorBytes(keystream, block));
    counter = incrementCounter(counter);
  }

  const c = new Uint8Array(numBlocks * 16);
  cipherBlocks.forEach((blk, i) => c.set(blk, i * 16));

  return {
    r, c,
    rHex: bytesToHex(r),
    cHex: bytesToHex(c),
    blocks: numBlocks,
  };
}

/**
 * Decrypt arbitrary-length ciphertext.
 * @param {string} keyHex
 * @param {string} rHex — nonce hex
 * @param {string} cHex — ciphertext hex
 * @returns {{ message: string, messageBytes: Uint8Array, messageHex: string }}
 */
export function Dec(keyHex, rHex, cHex) {
  const key = hexToBytes(normalizeKeyHex(keyHex));
  const r = hexToBytes(rHex.padEnd(32, '0').slice(0, 32));
  const cBytes = hexToBytes(cHex);
  const numBlocks = Math.ceil(cBytes.length / 16);

  const plainBlocks = [];
  let counter = new Uint8Array(r);
  for (let i = 0; i < numBlocks; i++) {
    const block = cBytes.slice(i * 16, (i + 1) * 16);
    const keystream = aesEncrypt(counter, key);
    plainBlocks.push(xorBytes(keystream, block));
    counter = incrementCounter(counter);
  }

  const padded = new Uint8Array(numBlocks * 16);
  plainBlocks.forEach((blk, i) => padded.set(blk, i * 16));
  const messageBytes = pkcs7Unpad(padded);

  return {
    message: bytesToString(messageBytes),
    messageBytes,
    messageHex: bytesToHex(messageBytes),
  };
}


/* ═══ IND-CPA Game Simulation ══════════════════════════════ */

/**
 * Run the IND-CPA security game.
 * @param {string} keyHex
 * @param {string} m0 — message 0
 * @param {string} m1 — message 1 (must be same length as m0)
 * @param {boolean} reuseNonce — if true, uses fixed nonce (broken)
 * @returns {{ b, challengeCipher, rHex, cHex }}
 */
export function cpaChallenge(keyHex, m0, m1, reuseNonce = false) {
  // Pad m1 to match m0 length if needed
  while (m1.length < m0.length) m1 += ' ';
  while (m0.length < m1.length) m0 += ' ';

  const b = Math.random() < 0.5 ? 0 : 1;
  const message = b === 0 ? m0 : m1;

  const fixedNonce = reuseNonce ? hexToBytes('00000000000000000000000000000001') : null;
  const result = Enc(keyHex, message, { reuseNonce: fixedNonce });

  return {
    b,
    rHex: result.rHex,
    cHex: result.cHex,
    m0, m1,
  };
}

/**
 * Run a full IND-CPA game simulation (automated adversary).
 * @param {number} rounds
 * @param {boolean} reuseNonce
 * @returns {{ rounds, correctGuesses, advantage, details }}
 */
export function runCPAGame(rounds = 50, reuseNonce = false) {
  const keyHex = bytesToHex(randomKey());
  let correctGuesses = 0;
  const details = [];

  for (let i = 0; i < rounds; i++) {
    const m0 = `Message_A_round_${i}_padding___`;
    const m1 = `Message_B_round_${i}_padding___`;

    const challenge = cpaChallenge(keyHex, m0, m1, reuseNonce);

    // Dummy adversary: random guess (should have ~0 advantage)
    let guess;
    if (reuseNonce) {
      // Broken variant: adversary can detect by encrypting m0 and comparing
      const enc0 = Enc(keyHex, m0, { reuseNonce: hexToBytes('00000000000000000000000000000001') });
      guess = enc0.cHex === challenge.cHex ? 0 : 1;
    } else {
      guess = Math.random() < 0.5 ? 0 : 1;
    }

    const correct = guess === challenge.b;
    if (correct) correctGuesses++;

    if (i < 5) {
      details.push({ round: i, b: challenge.b, guess, correct, cHex: challenge.cHex.slice(0, 16) + '...' });
    }
  }

  const advantage = Math.abs((correctGuesses / rounds) - 0.5) * 2;

  return {
    rounds,
    correctGuesses,
    advantage: Math.round(advantage * 1000) / 1000,
    reuseNonce,
    message: reuseNonce
      ? `BROKEN: Advantage = ${advantage.toFixed(3)} (nonce reuse allows trivial distinguishing)`
      : `SECURE: Advantage = ${advantage.toFixed(3)} (close to 0 — indistinguishable)`,
    details,
  };
}

export { stringToBytes, bytesToString, pkcs7Pad, pkcs7Unpad, randomNonce, incrementCounter };
