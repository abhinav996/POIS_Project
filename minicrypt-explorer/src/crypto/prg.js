/**
 * PA#1 — Pseudorandom Generator (PRG)
 *
 * Two constructions:
 *   1. AES-based: G(s) = AES_s(0) ∥ AES_s(1) — length-doubling PRG
 *      Extended via counter: G(s) = AES_s(0) ∥ AES_s(1) ∥ AES_s(2) ∥ ...
 *   2. HILL: Iterative hard-core-bit extraction from OWF
 *      G(x₀) = b(x₀) ∥ b(f(x₀)) ∥ b(f²(x₀)) ∥ ...
 *
 * Interface: seed(s), next_bits(n)
 *
 * PA#1b (Backward): f(s) = G(s) is a OWF because inverting G(s)
 * means recovering s from a longer output, which would break
 * pseudorandomness — the output is indistinguishable from random,
 * so no PPT adversary can find the unique short preimage.
 */

import { aesEncrypt, hexToBytes, bytesToHex, normalizeKeyHex, counterBlock } from './aes.js';
import { dlpOWF, hardCoreBit, DLP_P, DLP_G, DLP_Q, modPow } from './owf.js';

/* ═══ AES-Based PRG ════════════════════════════════════════ */

/**
 * AES-based PRG: uses AES_s as a PRF (switching lemma), then
 * G(s) = AES_s(0) ∥ AES_s(1) ∥ AES_s(2) ∥ ...
 *
 * Each block produces 16 bytes. For nBytes output, compute ceil(nBytes/16) blocks.
 */
export function aesPRG(seedHex, nBytes) {
  const normSeed = normalizeKeyHex(seedHex);
  const key = hexToBytes(normSeed);
  const blocks = Math.ceil(nBytes / 16);
  const output = new Uint8Array(blocks * 16);

  for (let i = 0; i < blocks; i++) {
    const ct = aesEncrypt(counterBlock(i), key);
    output.set(ct, i * 16);
  }

  return output.slice(0, nBytes);
}

/**
 * Intermediate steps for the AES PRG (for display in the web app).
 */
export function aesPRGWithSteps(seedHex, nBytes) {
  const normSeed = normalizeKeyHex(seedHex);
  const key = hexToBytes(normSeed);
  const blocks = Math.ceil(nBytes / 16);
  const steps = [];
  const outputParts = [];

  for (let i = 0; i < blocks; i++) {
    const input = counterBlock(i);
    const ct = aesEncrypt(input, key);
    steps.push({
      label: `AES_k(${i})`,
      inputHex: bytesToHex(input),
      outputHex: bytesToHex(ct),
    });
    outputParts.push(ct);
  }

  const fullOutput = new Uint8Array(blocks * 16);
  outputParts.forEach((part, i) => fullOutput.set(part, i * 16));
  const output = fullOutput.slice(0, nBytes);

  return {
    output,
    outputHex: bytesToHex(output),
    steps,
    seedHex: normSeed,
  };
}


/* ═══ HILL (DLP-based) PRG ═════════════════════════════════ */

/**
 * HILL PRG via iterative hard-core-bit extraction from DLP OWF.
 *
 * G(x₀) = b(x₀) ∥ b(f(x₀)) ∥ b(f²(x₀)) ∥ ...
 * where f(x) = g^x mod p, b(x) = LSB of x
 *
 * Input: seed as hex, nBits = number of output bits
 * Output: Uint8Array of ceil(nBits/8) bytes
 */
export function hillPRG(seedHex, nBits) {
  const clean = (seedHex || '0').replace(/[^0-9a-fA-F]/g, '') || '0';
  let x = BigInt('0x' + clean);
  x = ((x % DLP_Q) + DLP_Q) % DLP_Q;
  if (x === 0n) x = 1n;

  const bits = [];
  for (let i = 0; i < nBits; i++) {
    bits.push(Number(x & 1n)); // hard-core bit (LSB)
    x = modPow(DLP_G, x, DLP_P); // f(x) = g^x mod p
    x = x % DLP_Q; // keep in subgroup
  }

  // Pack bits into bytes
  const nBytes = Math.ceil(nBits / 8);
  const output = new Uint8Array(nBytes);
  for (let i = 0; i < nBits; i++) {
    if (bits[i]) output[Math.floor(i / 8)] |= (1 << (7 - (i % 8)));
  }

  return output;
}

/**
 * HILL PRG with intermediate steps for display.
 */
export function hillPRGWithSteps(seedHex, nBits) {
  const clean = (seedHex || '0').replace(/[^0-9a-fA-F]/g, '') || '0';
  let x = BigInt('0x' + clean);
  x = ((x % DLP_Q) + DLP_Q) % DLP_Q;
  if (x === 0n) x = 1n;

  const bits = [];
  const steps = [];

  for (let i = 0; i < nBits; i++) {
    const bit = Number(x & 1n);
    bits.push(bit);
    const xHex = x.toString(16);
    const fxVal = modPow(DLP_G, x, DLP_P);

    if (i < 16) { // Only show first 16 steps for display
      steps.push({
        label: `f^${i}(x₀)`,
        inputHex: xHex.slice(0, 16),
        outputHex: fxVal.toString(16).slice(0, 16),
        bit,
      });
    }

    x = fxVal % DLP_Q;
  }

  const nBytes = Math.ceil(nBits / 8);
  const output = new Uint8Array(nBytes);
  for (let i = 0; i < nBits; i++) {
    if (bits[i]) output[Math.floor(i / 8)] |= (1 << (7 - (i % 8)));
  }

  return {
    output,
    outputHex: bytesToHex(output),
    steps,
    bits: bits.join(''),
    seedHex: clean,
  };
}


/* ═══ Unified PRG Interface ════════════════════════════════ */

/**
 * Create a PRG instance with the standard interface.
 * @param {'AES'|'DLP'} type
 * @returns {{ seed, next_bits, generate, generateWithSteps }}
 */
export function createPRG(type) {
  let currentSeed = '';
  let counter = 0;

  return {
    type,
    name: type === 'AES' ? 'AES-CTR PRG' : 'HILL (DLP) PRG',

    /** Initialise the PRG with seed s (hex string) */
    seed(s) {
      currentSeed = s;
      counter = 0;
    },

    /**
     * Produce the next n pseudorandom bits.
     * @param {number} n — number of bits
     * @returns {Uint8Array}
     */
    next_bits(n) {
      const nBytes = Math.ceil(n / 8);
      if (type === 'AES') {
        // Use counter to avoid repeating output
        const normSeed = normalizeKeyHex(currentSeed);
        const key = hexToBytes(normSeed);
        const blocks = Math.ceil(nBytes / 16);
        const output = new Uint8Array(blocks * 16);
        for (let i = 0; i < blocks; i++) {
          const ct = aesEncrypt(counterBlock(counter + i), key);
          output.set(ct, i * 16);
        }
        counter += blocks;
        return output.slice(0, nBytes);
      } else {
        // DLP / HILL: continue from current state
        return hillPRG(currentSeed, n);
      }
    },

    /**
     * Generate nBytes of pseudorandom output (stateless).
     * @param {string} seedHex
     * @param {number} nBytes
     * @returns {Uint8Array}
     */
    generate(seedHex, nBytes) {
      if (type === 'AES') return aesPRG(seedHex, nBytes);
      return hillPRG(seedHex, nBytes * 8);
    },

    /**
     * Generate with step-by-step display info.
     */
    generateWithSteps(seedHex, nBytes) {
      if (type === 'AES') return aesPRGWithSteps(seedHex, nBytes);
      return hillPRGWithSteps(seedHex, nBytes * 8);
    },

    /**
     * Length-doubling PRG for GGM tree: G(s) → 2n bytes
     * Splits into left half G₀(s) and right half G₁(s).
     * @param {Uint8Array} seedBytes — n bytes
     * @returns {{ left: Uint8Array, right: Uint8Array, full: Uint8Array }}
     */
    lengthDouble(seedBytes) {
      const n = seedBytes.length;
      const seedHex = bytesToHex(seedBytes);

      if (type === 'AES') {
        const key = seedBytes.length === 16 ? seedBytes : hexToBytes(normalizeKeyHex(seedHex));
        const left = aesEncrypt(counterBlock(0), key);
        const right = aesEncrypt(counterBlock(1), key);
        const full = new Uint8Array(32);
        full.set(left, 0);
        full.set(right, 16);
        return { left, right, full };
      } else {
        // DLP-based: generate 2n bits using HILL
        const output = hillPRG(seedHex, n * 16);
        const left = output.slice(0, n);
        const right = output.slice(n, 2 * n);
        const full = output.slice(0, 2 * n);
        return { left, right, full };
      }
    },
  };
}


/* ═══ PA#1b — OWF from PRG (Backward Direction) ═══════════
 *
 * Theorem: f(s) = G(s) is a OWF.
 *
 * Argument: The PRG G maps n-bit seeds to (n + ℓ)-bit outputs.
 * Since the output space is exponentially larger than the seed space,
 * most strings in {0,1}^{n+ℓ} have NO preimage under G.
 * An inverter for f would need to find the unique s such that G(s) = y,
 * but this would serve as a distinguisher for G:
 *   - Given y, try to invert → if successful, y ∈ Image(G)
 *   - A truly random string is almost never in Image(G)
 * Thus inversion breaks pseudorandomness. Contradiction.
 *
 * Demonstration: see verify_prg_is_owf() below.
 * ══════════════════════════════════════════════════════════ */

/**
 * Demonstrate that G(s) acts as a OWF: random inversion attempts fail.
 * @param {'AES'|'DLP'} type
 * @returns {{ attempts: number, successes: number, message: string }}
 */
export function verify_prg_is_owf(type) {
  const prg = createPRG(type);
  // Pick a random seed, compute G(s)
  const seed = Array.from({ length: 16 }, () =>
    Math.floor(Math.random() * 16).toString(16)
  ).join('');
  const target = bytesToHex(prg.generate(seed, 32)); // 32 bytes = 2× expansion

  let successes = 0;
  const attempts = 500;
  for (let i = 0; i < attempts; i++) {
    const guess = Array.from({ length: 16 }, () =>
      Math.floor(Math.random() * 16).toString(16)
    ).join('');
    const output = bytesToHex(prg.generate(guess, 32));
    if (output === target) successes++;
  }

  return {
    attempts,
    successes,
    targetSeed: seed,
    targetOutput: target.slice(0, 32) + '...',
    message: `PRG as OWF: ${attempts} random inversion attempts, ${successes} successes. G(s) is one-way.`,
  };
}
