/**
 * PA#4 — Block Cipher Modes of Operation
 *
 * Three modes: CBC, OFB, CTR
 * All use AES-128 as the block cipher E_k.
 * Unified API: Encrypt(mode, k, M), Decrypt(mode, k, C)
 *
 * Attack demos: CBC IV-reuse, OFB keystream-reuse
 */

import { aesEncrypt, aesDecrypt, hexToBytes, bytesToHex, normalizeKeyHex, xorBytes } from './aes.js';
import { pkcs7Pad, pkcs7Unpad, randomNonce, incrementCounter, stringToBytes, bytesToString } from './cpa.js';

/* ═══ CBC — Cipher Block Chaining ══════════════════════════ */

/**
 * CBC Encrypt: Cᵢ = E_k(Cᵢ₋₁ ⊕ Mᵢ), C₀ = IV
 * @param {string} keyHex
 * @param {string|Uint8Array} message
 * @param {Uint8Array} [fixedIV] — optional fixed IV for attack demo
 * @returns {{ ivHex, cHex, iv, c, blocks, intermediates }}
 */
export function CBC_Enc(keyHex, message, fixedIV = null) {
  const key = hexToBytes(normalizeKeyHex(keyHex));
  const msgBytes = typeof message === 'string' ? stringToBytes(message) : message;
  const padded = pkcs7Pad(msgBytes);
  const numBlocks = padded.length / 16;
  const iv = fixedIV || randomNonce();

  const cipherBlocks = [];
  const intermediates = [];
  let prev = new Uint8Array(iv);

  for (let i = 0; i < numBlocks; i++) {
    const block = padded.slice(i * 16, (i + 1) * 16);
    const xored = xorBytes(prev, block);
    const encrypted = aesEncrypt(xored, key);
    intermediates.push({
      blockIndex: i,
      plainBlock: bytesToHex(block),
      xorWithPrev: bytesToHex(xored),
      cipherBlock: bytesToHex(encrypted),
    });
    cipherBlocks.push(encrypted);
    prev = encrypted;
  }

  const c = new Uint8Array(numBlocks * 16);
  cipherBlocks.forEach((blk, i) => c.set(blk, i * 16));

  return { iv, c, ivHex: bytesToHex(iv), cHex: bytesToHex(c), blocks: numBlocks, intermediates };
}

/**
 * CBC Decrypt: Mᵢ = D_k(Cᵢ) ⊕ Cᵢ₋₁
 */
export function CBC_Dec(keyHex, ivHex, cHex) {
  const key = hexToBytes(normalizeKeyHex(keyHex));
  const iv = hexToBytes(ivHex.padEnd(32, '0').slice(0, 32));
  const cBytes = hexToBytes(cHex);
  const numBlocks = Math.ceil(cBytes.length / 16);

  const plainBlocks = [];
  const intermediates = [];
  let prev = new Uint8Array(iv);

  for (let i = 0; i < numBlocks; i++) {
    const block = cBytes.slice(i * 16, (i + 1) * 16);
    const decrypted = aesDecrypt(block, key);
    const plain = xorBytes(decrypted, prev);
    intermediates.push({
      blockIndex: i,
      cipherBlock: bytesToHex(block),
      decrypted: bytesToHex(decrypted),
      plainBlock: bytesToHex(plain),
    });
    plainBlocks.push(plain);
    prev = block;
  }

  const padded = new Uint8Array(numBlocks * 16);
  plainBlocks.forEach((blk, i) => padded.set(blk, i * 16));
  const messageBytes = pkcs7Unpad(padded);

  return { message: bytesToString(messageBytes), messageBytes, messageHex: bytesToHex(messageBytes), intermediates };
}


/* ═══ OFB — Output Feedback ════════════════════════════════ */

/**
 * OFB Encrypt/Decrypt (identical operations):
 * O₀ = IV, Oᵢ = E_k(Oᵢ₋₁), Cᵢ = Mᵢ ⊕ Oᵢ
 */
export function OFB_Enc(keyHex, message, fixedIV = null) {
  const key = hexToBytes(normalizeKeyHex(keyHex));
  const msgBytes = typeof message === 'string' ? stringToBytes(message) : message;
  const padded = pkcs7Pad(msgBytes);
  const numBlocks = padded.length / 16;
  const iv = fixedIV || randomNonce();

  const cipherBlocks = [];
  const intermediates = [];
  let feedback = new Uint8Array(iv);

  for (let i = 0; i < numBlocks; i++) {
    const keystream = aesEncrypt(feedback, key);
    const block = padded.slice(i * 16, (i + 1) * 16);
    const encrypted = xorBytes(keystream, block);
    intermediates.push({
      blockIndex: i,
      feedbackIn: bytesToHex(feedback),
      keystreamBlock: bytesToHex(keystream),
      plainBlock: bytesToHex(block),
      cipherBlock: bytesToHex(encrypted),
    });
    cipherBlocks.push(encrypted);
    feedback = keystream; // Output feedback: next input is keystream, NOT ciphertext
  }

  const c = new Uint8Array(numBlocks * 16);
  cipherBlocks.forEach((blk, i) => c.set(blk, i * 16));

  return { iv, c, ivHex: bytesToHex(iv), cHex: bytesToHex(c), blocks: numBlocks, intermediates };
}

/**
 * OFB Decrypt — identical to OFB Encrypt (symmetric stream cipher)
 */
export function OFB_Dec(keyHex, ivHex, cHex) {
  const key = hexToBytes(normalizeKeyHex(keyHex));
  const iv = hexToBytes(ivHex.padEnd(32, '0').slice(0, 32));
  const cBytes = hexToBytes(cHex);
  const numBlocks = Math.ceil(cBytes.length / 16);

  const plainBlocks = [];
  const intermediates = [];
  let feedback = new Uint8Array(iv);

  for (let i = 0; i < numBlocks; i++) {
    const keystream = aesEncrypt(feedback, key);
    const block = cBytes.slice(i * 16, (i + 1) * 16);
    const decrypted = xorBytes(keystream, block);
    intermediates.push({
      blockIndex: i,
      keystreamBlock: bytesToHex(keystream),
      cipherBlock: bytesToHex(block),
      plainBlock: bytesToHex(decrypted),
    });
    plainBlocks.push(decrypted);
    feedback = keystream;
  }

  const padded = new Uint8Array(numBlocks * 16);
  plainBlocks.forEach((blk, i) => padded.set(blk, i * 16));
  const messageBytes = pkcs7Unpad(padded);

  return { message: bytesToString(messageBytes), messageBytes, messageHex: bytesToHex(messageBytes), intermediates };
}


/* ═══ CTR — Counter Mode ═══════════════════════════════════ */

/**
 * CTR Encrypt: Cᵢ = Mᵢ ⊕ F_k(r+i)
 * Fully parallelisable.
 */
export function CTR_Enc(keyHex, message, fixedNonce = null) {
  const key = hexToBytes(normalizeKeyHex(keyHex));
  const msgBytes = typeof message === 'string' ? stringToBytes(message) : message;
  const padded = pkcs7Pad(msgBytes);
  const numBlocks = padded.length / 16;
  const nonce = fixedNonce || randomNonce();

  const cipherBlocks = [];
  const intermediates = [];

  for (let i = 0; i < numBlocks; i++) {
    const counter = new Uint8Array(nonce);
    // Add block index to last 4 bytes
    const offset = i;
    counter[15] = (counter[15] + offset) & 0xff;
    if (offset > 0 && counter[15] < offset) {
      counter[14] = (counter[14] + 1) & 0xff;
    }

    const keystream = aesEncrypt(counter, key);
    const block = padded.slice(i * 16, (i + 1) * 16);
    const encrypted = xorBytes(keystream, block);
    intermediates.push({
      blockIndex: i,
      counterValue: bytesToHex(counter),
      keystreamBlock: bytesToHex(keystream),
      plainBlock: bytesToHex(block),
      cipherBlock: bytesToHex(encrypted),
    });
    cipherBlocks.push(encrypted);
  }

  const c = new Uint8Array(numBlocks * 16);
  cipherBlocks.forEach((blk, i) => c.set(blk, i * 16));

  return { nonce, c, nonceHex: bytesToHex(nonce), cHex: bytesToHex(c), blocks: numBlocks, intermediates };
}

/**
 * CTR Decrypt: Mᵢ = Cᵢ ⊕ F_k(r+i)
 */
export function CTR_Dec(keyHex, nonceHex, cHex) {
  const key = hexToBytes(normalizeKeyHex(keyHex));
  const nonce = hexToBytes(nonceHex.padEnd(32, '0').slice(0, 32));
  const cBytes = hexToBytes(cHex);
  const numBlocks = Math.ceil(cBytes.length / 16);

  const plainBlocks = [];
  const intermediates = [];

  for (let i = 0; i < numBlocks; i++) {
    const counter = new Uint8Array(nonce);
    counter[15] = (counter[15] + i) & 0xff;
    if (i > 0 && counter[15] < i) counter[14] = (counter[14] + 1) & 0xff;

    const keystream = aesEncrypt(counter, key);
    const block = cBytes.slice(i * 16, (i + 1) * 16);
    const decrypted = xorBytes(keystream, block);
    intermediates.push({
      blockIndex: i,
      counterValue: bytesToHex(counter),
      keystreamBlock: bytesToHex(keystream),
      cipherBlock: bytesToHex(block),
      plainBlock: bytesToHex(decrypted),
    });
    plainBlocks.push(decrypted);
  }

  const padded = new Uint8Array(numBlocks * 16);
  plainBlocks.forEach((blk, i) => padded.set(blk, i * 16));
  const messageBytes = pkcs7Unpad(padded);

  return { message: bytesToString(messageBytes), messageBytes, messageHex: bytesToHex(messageBytes), intermediates };
}


/* ═══ Unified Mode API ═════════════════════════════════════ */

/**
 * Encrypt with any mode.
 * @param {'CBC'|'OFB'|'CTR'} mode
 * @param {string} keyHex
 * @param {string|Uint8Array} message
 * @param {object} [opts] — { fixedIV }
 */
export function Encrypt(mode, keyHex, message, opts = {}) {
  switch (mode) {
    case 'CBC': return CBC_Enc(keyHex, message, opts.fixedIV || null);
    case 'OFB': return OFB_Enc(keyHex, message, opts.fixedIV || null);
    case 'CTR': return CTR_Enc(keyHex, message, opts.fixedIV || null);
    default: throw new Error(`Unknown mode: ${mode}`);
  }
}

/**
 * Decrypt with any mode.
 * @param {'CBC'|'OFB'|'CTR'} mode
 * @param {string} keyHex
 * @param {string} ivOrNonceHex
 * @param {string} cHex
 */
export function Decrypt(mode, keyHex, ivOrNonceHex, cHex) {
  switch (mode) {
    case 'CBC': return CBC_Dec(keyHex, ivOrNonceHex, cHex);
    case 'OFB': return OFB_Dec(keyHex, ivOrNonceHex, cHex);
    case 'CTR': return CTR_Dec(keyHex, ivOrNonceHex, cHex);
    default: throw new Error(`Unknown mode: ${mode}`);
  }
}


/* ═══ Attack Demos ═════════════════════════════════════════ */

/**
 * Attack A — CBC IV-Reuse: identical plaintext blocks → identical ciphertext blocks.
 */
export function cbcIVReuseAttack(keyHex) {
  const fixedIV = hexToBytes('00112233445566778899aabbccddeeff');
  const m1 = 'Hello World!AAAA' + 'Second block!!!!' + 'Third block here';
  const m2 = 'Hello World!AAAA' + 'Different block!' + 'Third block here';

  const enc1 = CBC_Enc(keyHex, m1, fixedIV);
  const enc2 = CBC_Enc(keyHex, m2, fixedIV);

  // Compare block-by-block
  const matches = [];
  for (let i = 0; i < Math.min(enc1.blocks, enc2.blocks); i++) {
    const b1 = enc1.cHex.slice(i * 32, (i + 1) * 32);
    const b2 = enc2.cHex.slice(i * 32, (i + 1) * 32);
    matches.push({ block: i, match: b1 === b2, c1: b1, c2: b2 });
  }

  return {
    m1, m2,
    enc1: { ivHex: enc1.ivHex, cHex: enc1.cHex },
    enc2: { ivHex: enc2.ivHex, cHex: enc2.cHex },
    matches,
    message: 'Block 0 matches (same plaintext + same IV = same ciphertext). Blocks 1-2 differ since CBC chains.',
  };
}

/**
 * Attack B — OFB Keystream-Reuse: c1 ⊕ c2 = m1 ⊕ m2.
 */
export function ofbKeystreamReuseAttack(keyHex) {
  const fixedIV = hexToBytes('aabbccddeeff00112233445566778899');
  const m1 = 'Secret message!!';
  const m2 = 'Attack vector!!!';

  const enc1 = OFB_Enc(keyHex, m1, fixedIV);
  const enc2 = OFB_Enc(keyHex, m2, fixedIV);

  // XOR ciphertexts to get m1 ⊕ m2
  const c1Bytes = hexToBytes(enc1.cHex.slice(0, 32));
  const c2Bytes = hexToBytes(enc2.cHex.slice(0, 32));
  const xored = xorBytes(c1Bytes, c2Bytes);
  const m1Bytes = stringToBytes(m1);
  const expectedXor = xorBytes(m1Bytes, stringToBytes(m2));

  return {
    m1, m2,
    c1Hex: enc1.cHex.slice(0, 32),
    c2Hex: enc2.cHex.slice(0, 32),
    xorCiphertexts: bytesToHex(xored),
    expectedPlaintextXor: bytesToHex(expectedXor),
    xorMatches: bytesToHex(xored) === bytesToHex(expectedXor),
    message: 'c₁ ⊕ c₂ = m₁ ⊕ m₂ — keystream cancels out, revealing plaintext relationship.',
  };
}


/* ═══ Correctness Tests ════════════════════════════════════ */

/**
 * Verify Dec(Enc(M)) = M for all modes and three message lengths.
 */
export function runCorrectnessTests(keyHex) {
  const tests = [];
  const messages = [
    { label: 'Short (5 bytes)', text: 'Hello' },
    { label: 'Exact 1 block (16 bytes)', text: 'Exactly16bytes!!' },
    { label: 'Multi-block (48 bytes)', text: 'This is a longer message spanning three blocks.' },
  ];

  for (const mode of ['CBC', 'OFB', 'CTR']) {
    for (const { label, text } of messages) {
      try {
        const enc = Encrypt(mode, keyHex, text);
        const ivOrNonce = mode === 'CTR' ? enc.nonceHex : enc.ivHex;
        const dec = Decrypt(mode, keyHex, ivOrNonce, enc.cHex);
        const pass = dec.message === text;
        tests.push({ mode, label, pass, expected: text, got: dec.message });
      } catch (e) {
        tests.push({ mode, label, pass: false, expected: text, got: `Error: ${e.message}` });
      }
    }
  }

  return tests;
}

/**
 * Simulate a bit flip in ciphertext block at given index and show error propagation.
 */
export function bitFlipDemo(mode, keyHex, message, blockIndex = 0) {
  const enc = Encrypt(mode, keyHex, message);
  const ivOrNonce = mode === 'CTR' ? enc.nonceHex : enc.ivHex;

  // Flip first bit of the target block
  const cBytes = hexToBytes(enc.cHex);
  const flipPos = blockIndex * 16;
  if (flipPos < cBytes.length) {
    cBytes[flipPos] ^= 0x80; // flip MSB
  }
  const flippedCHex = bytesToHex(cBytes);

  // Decrypt original and flipped
  const original = Decrypt(mode, keyHex, ivOrNonce, enc.cHex);
  const flipped = Decrypt(mode, keyHex, ivOrNonce, flippedCHex);

  // Compare block by block
  const origBlocks = [];
  const flipBlocks = [];
  const corrupted = [];
  const numBlocks = enc.blocks;

  for (let i = 0; i < numBlocks; i++) {
    const ob = original.messageHex.slice(i * 32, (i + 1) * 32) || '';
    const fb = flipped.messageHex.slice(i * 32, (i + 1) * 32) || '';
    origBlocks.push(ob);
    flipBlocks.push(fb);
    corrupted.push(ob !== fb);
  }

  return {
    mode,
    blockIndex,
    origBlocks,
    flipBlocks,
    corrupted,
    numCorrupted: corrupted.filter(Boolean).length,
    originalMessage: original.message,
    flippedMessage: flipped.message,
  };
}
