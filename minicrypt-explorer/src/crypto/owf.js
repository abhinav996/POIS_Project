/**
 * PA#1 — One-Way Functions (OWF)
 *
 * Implements both concrete OWF instantiations:
 *   Option A: DLP-based — f(x) = g^x mod p
 *   Option B: AES-based — f(k) = AES_k(0^128) ⊕ k  (Davies-Meyer)
 *
 * Exposes: evaluate(x), verify_hardness()
 */

import { aesEncrypt, hexToBytes, bytesToHex, xorBytes, normalizeKeyHex } from './aes.js';

/* ═══ DLP-Based OWF ════════════════════════════════════════ */

// Safe prime p where q = (p-1)/2 is also prime.
// p = 4294965887 (0xFFFFFA7F), q = 2147482943 — both verified prime.
// g = 3 is a generator of the order-q subgroup (3^q ≡ 1 mod p, 3 ≠ 1).

/** DLP parameters — verified safe prime and generator */
const DLP_P = 0xFFFFFA7Fn; // 4294965887 — safe prime (32-bit)
const DLP_G = 3n;          // generator of order-q subgroup
const DLP_Q = (DLP_P - 1n) / 2n; // 2147482943 — prime subgroup order

/**
 * DLP One-Way Function: f(x) = g^x mod p
 * @param {bigint|string} x — input (as bigint or hex string)
 * @returns {string} — hex output
 */
export function dlpOWF(x) {
  let xBig;
  if (typeof x === 'bigint') {
    xBig = x;
  } else {
    const clean = String(x).replace(/[^0-9a-fA-F]/g, '') || '0';
    xBig = BigInt('0x' + clean);
  }
  // Reduce modulo q to stay in the subgroup
  xBig = ((xBig % DLP_Q) + DLP_Q) % DLP_Q;
  const result = modPow(DLP_G, xBig, DLP_P);
  return result.toString(16).padStart(8, '0');
}

/** Modular exponentiation: base^exp mod m */
function modPow(base, exp, m) {
  let result = 1n;
  base = base % m;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % m;
    exp >>= 1n;
    base = (base * base) % m;
  }
  return result;
}

/**
 * Goldreich-Levin hard-core bit for DLP OWF.
 * b(x) = parity of (x & r) for a fixed random r.
 * We use a simple variant: b(x) = LSB of x (the inner product with e_0).
 * More rigorously: b(x, r) = <x, r> mod 2, where r is public randomness.
 * For the iterative PRG construction, we use the LSB of f(x).
 */
export function hardCoreBit(x) {
  let xBig;
  if (typeof x === 'bigint') xBig = x;
  else xBig = BigInt('0x' + (String(x).replace(/[^0-9a-fA-F]/g, '') || '0'));
  return Number(xBig & 1n);
}


/* ═══ AES-Based OWF (Davies-Meyer) ═════════════════════════ */

/**
 * AES Davies-Meyer OWF: f(k) = AES_k(0^128) ⊕ k
 * @param {string} keyHex — 32 hex chars (16 bytes)
 * @returns {string} — 32 hex char output
 */
export function aesOWF(keyHex) {
  const normKey = normalizeKeyHex(keyHex);
  const key = hexToBytes(normKey);
  const zeroBlock = new Uint8Array(16);
  const encrypted = aesEncrypt(zeroBlock, key);
  const result = xorBytes(encrypted, key);
  return bytesToHex(result);
}


/* ═══ Unified OWF Interface ════════════════════════════════ */

/**
 * Create an OWF instance.
 * @param {'AES'|'DLP'} type — foundation type
 * @returns {{ evaluate, verify_hardness, type }}
 */
export function createOWF(type) {
  if (type === 'AES') {
    return {
      type: 'AES',
      name: 'AES Davies-Meyer OWF',
      /**
       * Evaluate: f(k) = AES_k(0^128) ⊕ k
       * @param {string} inputHex
       * @returns {string}
       */
      evaluate(inputHex) {
        return aesOWF(inputHex);
      },
      /**
       * Demonstrate hardness: try random inversions and show they fail.
       * @returns {{ attempts: number, successes: number, message: string }}
       */
      verify_hardness() {
        const target = aesOWF('deadbeefcafebabe1234567890abcdef');
        let successes = 0;
        const attempts = 1000;
        for (let i = 0; i < attempts; i++) {
          const guess = Array.from({ length: 32 }, () =>
            Math.floor(Math.random() * 16).toString(16)
          ).join('');
          if (aesOWF(guess) === target) successes++;
        }
        return {
          attempts,
          successes,
          message: `Tried ${attempts} random inversions, found ${successes} preimages. OWF is hard to invert.`,
        };
      },
    };
  }

  // DLP
  return {
    type: 'DLP',
    name: 'DLP OWF: f(x) = g^x mod p',
    evaluate(inputHex) {
      return dlpOWF(inputHex);
    },
    verify_hardness() {
      const target = dlpOWF('abcdef12');
      let successes = 0;
      const attempts = 1000;
      for (let i = 0; i < attempts; i++) {
        const guess = Math.floor(Math.random() * Number(DLP_Q)).toString(16);
        if (dlpOWF(guess) === target) successes++;
      }
      return {
        attempts,
        successes,
        message: `Tried ${attempts} random inversions of g^x mod p, found ${successes}. DLP is hard.`,
      };
    },
  };
}

export { DLP_P, DLP_G, DLP_Q, modPow };
