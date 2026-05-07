/**
 * AES-128 — Full implementation from scratch (No library)
 *
 * Operates on 128-bit (16-byte) blocks with 128-bit keys.
 * 10 rounds: SubBytes → ShiftRows → MixColumns → AddRoundKey
 * Final round omits MixColumns.
 */

// ── S-Box (Forward) ───────────────────────────────────────
const SBOX = new Uint8Array([
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]);

// ── Inverse S-Box ─────────────────────────────────────────
const INV_SBOX = new Uint8Array(256);
for (let i = 0; i < 256; i++) INV_SBOX[SBOX[i]] = i;

// ── Round constants ───────────────────────────────────────
const RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36];

// ── GF(2^8) multiplication ────────────────────────────────
function gmul(a, b) {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b; // irreducible polynomial x^8 + x^4 + x^3 + x + 1
    b >>= 1;
  }
  return p;
}

// ── Key Expansion ─────────────────────────────────────────
function keyExpansion(key) {
  // key: Uint8Array(16), returns Uint8Array(176) — 11 round keys × 16 bytes
  const w = new Uint8Array(176);
  w.set(key);

  for (let i = 4; i < 44; i++) {
    const off = i * 4;
    const prev = off - 4;
    const prevRound = off - 16;

    if (i % 4 === 0) {
      // RotWord + SubWord + Rcon
      w[off]     = w[prevRound]     ^ SBOX[w[prev + 1]] ^ RCON[(i / 4) - 1];
      w[off + 1] = w[prevRound + 1] ^ SBOX[w[prev + 2]];
      w[off + 2] = w[prevRound + 2] ^ SBOX[w[prev + 3]];
      w[off + 3] = w[prevRound + 3] ^ SBOX[w[prev]];
    } else {
      w[off]     = w[prevRound]     ^ w[prev];
      w[off + 1] = w[prevRound + 1] ^ w[prev + 1];
      w[off + 2] = w[prevRound + 2] ^ w[prev + 2];
      w[off + 3] = w[prevRound + 3] ^ w[prev + 3];
    }
  }
  return w;
}

// ── Core Transformations ──────────────────────────────────

function subBytes(state) {
  for (let i = 0; i < 16; i++) state[i] = SBOX[state[i]];
}

function invSubBytes(state) {
  for (let i = 0; i < 16; i++) state[i] = INV_SBOX[state[i]];
}

function shiftRows(state) {
  // Row 1: shift left 1
  let t = state[1]; state[1] = state[5]; state[5] = state[9]; state[9] = state[13]; state[13] = t;
  // Row 2: shift left 2
  t = state[2]; state[2] = state[10]; state[10] = t;
  t = state[6]; state[6] = state[14]; state[14] = t;
  // Row 3: shift left 3 (= right 1)
  t = state[15]; state[15] = state[11]; state[11] = state[7]; state[7] = state[3]; state[3] = t;
}

function invShiftRows(state) {
  let t = state[13]; state[13] = state[9]; state[9] = state[5]; state[5] = state[1]; state[1] = t;
  t = state[2]; state[2] = state[10]; state[10] = t;
  t = state[6]; state[6] = state[14]; state[14] = t;
  t = state[3]; state[3] = state[7]; state[7] = state[11]; state[11] = state[15]; state[15] = t;
}

function mixColumns(state) {
  for (let c = 0; c < 4; c++) {
    const i = c * 4;
    const a0 = state[i], a1 = state[i+1], a2 = state[i+2], a3 = state[i+3];
    state[i]   = gmul(2,a0) ^ gmul(3,a1) ^ a2 ^ a3;
    state[i+1] = a0 ^ gmul(2,a1) ^ gmul(3,a2) ^ a3;
    state[i+2] = a0 ^ a1 ^ gmul(2,a2) ^ gmul(3,a3);
    state[i+3] = gmul(3,a0) ^ a1 ^ a2 ^ gmul(2,a3);
  }
}

function invMixColumns(state) {
  for (let c = 0; c < 4; c++) {
    const i = c * 4;
    const a0 = state[i], a1 = state[i+1], a2 = state[i+2], a3 = state[i+3];
    state[i]   = gmul(14,a0) ^ gmul(11,a1) ^ gmul(13,a2) ^ gmul(9,a3);
    state[i+1] = gmul(9,a0)  ^ gmul(14,a1) ^ gmul(11,a2) ^ gmul(13,a3);
    state[i+2] = gmul(13,a0) ^ gmul(9,a1)  ^ gmul(14,a2) ^ gmul(11,a3);
    state[i+3] = gmul(11,a0) ^ gmul(13,a1) ^ gmul(9,a2)  ^ gmul(14,a3);
  }
}

function addRoundKey(state, roundKey, roundNum) {
  const off = roundNum * 16;
  for (let i = 0; i < 16; i++) state[i] ^= roundKey[off + i];
}

// ── Encrypt / Decrypt ─────────────────────────────────────

/**
 * AES-128 Encrypt a single 16-byte block.
 * @param {Uint8Array} plaintext — 16 bytes
 * @param {Uint8Array} key — 16 bytes
 * @returns {Uint8Array} — 16-byte ciphertext
 */
export function aesEncrypt(plaintext, key) {
  const roundKeys = keyExpansion(key);
  const state = new Uint8Array(plaintext);

  addRoundKey(state, roundKeys, 0);

  for (let round = 1; round <= 9; round++) {
    subBytes(state);
    shiftRows(state);
    mixColumns(state);
    addRoundKey(state, roundKeys, round);
  }

  // Final round (no MixColumns)
  subBytes(state);
  shiftRows(state);
  addRoundKey(state, roundKeys, 10);

  return state;
}

/**
 * AES-128 Decrypt a single 16-byte block.
 * @param {Uint8Array} ciphertext — 16 bytes
 * @param {Uint8Array} key — 16 bytes
 * @returns {Uint8Array} — 16-byte plaintext
 */
export function aesDecrypt(ciphertext, key) {
  const roundKeys = keyExpansion(key);
  const state = new Uint8Array(ciphertext);

  addRoundKey(state, roundKeys, 10);

  for (let round = 9; round >= 1; round--) {
    invShiftRows(state);
    invSubBytes(state);
    addRoundKey(state, roundKeys, round);
    invMixColumns(state);
  }

  invShiftRows(state);
  invSubBytes(state);
  addRoundKey(state, roundKeys, 0);

  return state;
}

// ── Utility ───────────────────────────────────────────────

/** Convert hex string to Uint8Array */
export function hexToBytes(hex) {
  const clean = hex.replace(/\s/g, '');
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.substr(i * 2, 2), 16);
  }
  return bytes;
}

/** Convert Uint8Array to hex string */
export function bytesToHex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

/** Pad or trim hex key to exactly 32 hex chars (16 bytes) */
export function normalizeKeyHex(hex) {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '');
  if (clean.length >= 32) return clean.slice(0, 32);
  return clean.padEnd(32, '0');
}

/** Generate a random 16-byte key */
export function randomKey() {
  const arr = new Uint8Array(16);
  crypto.getRandomValues(arr);
  return arr;
}

/** Create a 16-byte block from a counter value */
export function counterBlock(n) {
  const block = new Uint8Array(16);
  // Store counter in last 4 bytes (big-endian)
  block[12] = (n >>> 24) & 0xff;
  block[13] = (n >>> 16) & 0xff;
  block[14] = (n >>> 8) & 0xff;
  block[15] = n & 0xff;
  return block;
}

/** XOR two Uint8Arrays */
export function xorBytes(a, b) {
  const result = new Uint8Array(Math.min(a.length, b.length));
  for (let i = 0; i < result.length; i++) result[i] = a[i] ^ b[i];
  return result;
}
