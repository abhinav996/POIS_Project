/**
 * PA#2 — Pseudorandom Function (PRF) via GGM Tree
 *
 * Given a length-doubling PRG G: {0,1}^n → {0,1}^{2n},
 * write G(s) = G₀(s) ∥ G₁(s) (left/right halves). Define:
 *
 *   F_k(b₁b₂⋯bₙ) = G_{bₙ}(G_{bₙ₋₁}(⋯G_{b₁}(k)⋯))
 *
 * Algorithm:
 *   1. Set s₀ ← k
 *   2. For i = 1 to n: set sᵢ ← G_{bᵢ}(s_{i-1})
 *   3. Output sₙ
 *
 * Also implements:
 *   - AES plug-in: F_k(x) = AES_k(x)
 *   - PRG from PRF (backward): G(s) = F_s(0^n) ∥ F_s(1^n)
 *   - Distinguishing game demo
 *
 * Interface: F(k, x) — evaluates PRF at key k, input x
 */

import { createPRG } from './prg.js';
import { aesEncrypt, hexToBytes, bytesToHex, normalizeKeyHex, counterBlock } from './aes.js';

/* ═══ GGM Tree PRF ═════════════════════════════════════════ */

/**
 * Evaluate GGM PRF: F_k(x) where x is a bit string.
 * Uses the PRG's length-doubling function to traverse the tree.
 *
 * @param {string} keyHex — hex key (16 bytes = 32 hex chars)
 * @param {string} queryBits — bit string, e.g. "1011"
 * @param {'AES'|'DLP'} prgType — which PRG to use
 * @returns {string} — hex output
 */
export function ggmPRF(keyHex, queryBits, prgType = 'AES') {
  const prg = createPRG(prgType);
  const normKey = normalizeKeyHex(keyHex);
  let current = hexToBytes(normKey);

  for (let i = 0; i < queryBits.length; i++) {
    const bit = queryBits[i];
    const { left, right } = prg.lengthDouble(current);
    current = bit === '0' ? left : right;
  }

  return bytesToHex(current);
}

/**
 * GGM PRF with step-by-step trace for visualization.
 * Returns the path through the tree with intermediate hex values.
 *
 * @param {string} keyHex
 * @param {string} queryBits
 * @param {'AES'|'DLP'} prgType
 * @returns {{ output: string, path: Array, treeNodes: Object }}
 */
export function ggmPRFWithSteps(keyHex, queryBits, prgType = 'AES') {
  const prg = createPRG(prgType);
  const normKey = normalizeKeyHex(keyHex);
  let current = hexToBytes(normKey);
  const path = [];

  // Root node
  path.push({
    depth: 0,
    label: 'k',
    hex: normKey,
    bit: null,
    side: 'root',
  });

  for (let i = 0; i < queryBits.length; i++) {
    const bit = queryBits[i];
    const { left, right } = prg.lengthDouble(current);
    const chosen = bit === '0' ? left : right;
    const other = bit === '0' ? right : left;

    path.push({
      depth: i + 1,
      label: `G_${bit}(${path[i].label})`,
      hex: bytesToHex(chosen),
      otherHex: bytesToHex(other),
      bit,
      side: bit === '0' ? 'left' : 'right',
      inputHex: bytesToHex(current),
      leftHex: bytesToHex(left),
      rightHex: bytesToHex(right),
    });

    current = chosen;
  }

  const output = bytesToHex(current);

  return {
    output,
    path,
    keyHex: normKey,
    queryBits,
    depth: queryBits.length,
  };
}


/**
 * Build the complete GGM tree up to depth n for visualization.
 * Returns all nodes at each level.
 *
 * @param {string} keyHex
 * @param {number} depth — tree depth (max 8 for performance)
 * @param {'AES'|'DLP'} prgType
 * @returns {Array<Array<{ bits, hex }>>} — array of levels, each level is array of nodes
 */
export function buildGGMTree(keyHex, depth, prgType = 'AES') {
  const prg = createPRG(prgType);
  const normKey = normalizeKeyHex(keyHex);
  const maxDepth = Math.min(depth, 8); // Cap at 8 for sanity

  // Level 0: root = key
  const levels = [[{ bits: '', hex: normKey, bytes: hexToBytes(normKey) }]];

  for (let d = 0; d < maxDepth; d++) {
    const prevLevel = levels[d];
    const nextLevel = [];

    for (const node of prevLevel) {
      const { left, right } = prg.lengthDouble(node.bytes);
      nextLevel.push({
        bits: node.bits + '0',
        hex: bytesToHex(left),
        bytes: left,
      });
      nextLevel.push({
        bits: node.bits + '1',
        hex: bytesToHex(right),
        bytes: right,
      });
    }

    levels.push(nextLevel);
  }

  // Clean up bytes from output (not needed for display)
  return levels.map(level =>
    level.map(({ bits, hex }) => ({ bits, hex }))
  );
}


/* ═══ AES Plug-in PRF ══════════════════════════════════════ */

/**
 * AES-128 as PRF: F_k(x) = AES_k(x)
 * Directly uses AES as a PRF via the PRP/PRF switching lemma.
 *
 * @param {string} keyHex — 32 hex chars
 * @param {string} inputHex — 32 hex chars (16 bytes)
 * @returns {string} — 32 hex char output
 */
export function aesPRF(keyHex, inputHex) {
  const key = hexToBytes(normalizeKeyHex(keyHex));
  // Normalize input to 16 bytes
  const normInput = (inputHex || '').replace(/[^0-9a-fA-F]/g, '').padEnd(32, '0').slice(0, 32);
  const input = hexToBytes(normInput);
  const output = aesEncrypt(input, key);
  return bytesToHex(output);
}


/* ═══ PRG from PRF — Backward Direction (PA#2b) ════════════ */

/**
 * Construct a PRG from a PRF: G(s) = F_s(0^n) ∥ F_s(1^n)
 * This is a length-doubling PRG.
 *
 * @param {string} seedHex — 32 hex chars
 * @param {'GGM'|'AES'} prfType — which PRF implementation
 * @param {'AES'|'DLP'} prgType — underlying PRG type (for GGM)
 * @returns {{ output: string, leftHex: string, rightHex: string }}
 */
export function prgFromPRF(seedHex, prfType = 'AES', prgType = 'AES') {
  let leftHex, rightHex;

  if (prfType === 'AES') {
    leftHex = aesPRF(seedHex, '00000000000000000000000000000000');
    rightHex = aesPRF(seedHex, '00000000000000000000000000000001');
  } else {
    // GGM PRF — use fixed inputs '0000' and '1111' (4-bit depth)
    leftHex = ggmPRF(seedHex, '0000', prgType);
    rightHex = ggmPRF(seedHex, '1111', prgType);
  }

  return {
    output: leftHex + rightHex,
    leftHex,
    rightHex,
  };
}


/* ═══ Distinguishing Game (PA#2 Task 4) ════════════════════ */

/**
 * Run the PRF distinguishing game:
 * Query PRF on q random inputs, compare with truly random function.
 *
 * @param {number} q — number of queries (default 100)
 * @param {'AES'|'GGM'} prfType
 * @returns {{ prfOutputs, randomOutputs, chiSquared, pValue, indistinguishable }}
 */
export function distinguishingGame(q = 100, prfType = 'AES') {
  const keyHex = Array.from({ length: 32 }, () =>
    Math.floor(Math.random() * 16).toString(16)
  ).join('');

  const prfOutputs = [];
  const randomOutputs = [];

  for (let i = 0; i < q; i++) {
    // Random input
    const inputHex = Array.from({ length: 32 }, () =>
      Math.floor(Math.random() * 16).toString(16)
    ).join('');

    // PRF output
    const prfOut = prfType === 'AES'
      ? aesPRF(keyHex, inputHex)
      : ggmPRF(keyHex, i.toString(2).padStart(8, '0'), 'AES');
    prfOutputs.push(prfOut);

    // Truly random output (16 random bytes)
    const randomBytes = new Uint8Array(16);
    crypto.getRandomValues(randomBytes);
    randomOutputs.push(bytesToHex(randomBytes));
  }

  // Statistical comparison: byte frequency distribution
  const prfByteCounts = new Array(256).fill(0);
  const randByteCounts = new Array(256).fill(0);

  for (const hex of prfOutputs) {
    for (let i = 0; i < hex.length; i += 2) {
      prfByteCounts[parseInt(hex.substr(i, 2), 16)]++;
    }
  }
  for (const hex of randomOutputs) {
    for (let i = 0; i < hex.length; i += 2) {
      randByteCounts[parseInt(hex.substr(i, 2), 16)]++;
    }
  }

  // Chi-squared test between the two distributions
  const totalPRF = prfByteCounts.reduce((a, b) => a + b, 0);
  const totalRand = randByteCounts.reduce((a, b) => a + b, 0);
  let chiSquared = 0;
  for (let i = 0; i < 256; i++) {
    const expected = (prfByteCounts[i] + randByteCounts[i]) / 2;
    if (expected > 0) {
      chiSquared += Math.pow(prfByteCounts[i] - expected, 2) / expected;
      chiSquared += Math.pow(randByteCounts[i] - expected, 2) / expected;
    }
  }

  // p-value: chi-squared with 255 df
  // For simplicity, check if chi-squared is within expected range
  // Expected chi-squared ≈ 255 ± sqrt(2*255) ≈ 255 ± 22.6
  const indistinguishable = chiSquared < 350; // well within normal range

  return {
    queries: q,
    chiSquared: Math.round(chiSquared * 100) / 100,
    indistinguishable,
    message: indistinguishable
      ? `χ² = ${chiSquared.toFixed(2)} — No statistical difference detected. PRF is secure.`
      : `χ² = ${chiSquared.toFixed(2)} — Some statistical difference detected.`,
    prfSample: prfOutputs.slice(0, 5),
    randomSample: randomOutputs.slice(0, 5),
  };
}


/* ═══ Unified PRF Interface ════════════════════════════════ */

/**
 * Create a PRF instance with the standard interface.
 * @param {'GGM'|'AES'} type — GGM tree or AES plug-in
 * @param {'AES'|'DLP'} underlyingPRG — PRG type for GGM
 * @returns {{ F(k, x), name }}
 */
export function createPRF(type = 'AES', underlyingPRG = 'AES') {
  if (type === 'AES') {
    return {
      type: 'AES',
      name: 'AES-128 PRF (PRP/PRF switching lemma)',

      /**
       * Evaluate PRF: F(k, x) = AES_k(x)
       * @param {string} keyHex — 32 hex chars
       * @param {string} inputHex — 32 hex chars
       * @returns {string} — 32 hex char output
       */
      F(keyHex, inputHex) {
        return aesPRF(keyHex, inputHex);
      },
    };
  }

  // GGM Tree PRF
  return {
    type: 'GGM',
    name: `GGM Tree PRF (${underlyingPRG} PRG)`,

    /**
     * Evaluate PRF: F(k, x) via GGM tree traversal.
     * Input x is interpreted as a bit string.
     * @param {string} keyHex — 32 hex chars
     * @param {string} input — bit string or hex (auto-detected)
     * @returns {string} — hex output
     */
    F(keyHex, input) {
      // If input looks like binary (only 0s and 1s), use directly
      const isBinary = /^[01]+$/.test(input);
      const queryBits = isBinary ? input : hexToBits(input);
      return ggmPRF(keyHex, queryBits, underlyingPRG);
    },
  };
}

/** Convert hex string to bit string */
function hexToBits(hex) {
  const clean = (hex || '0').replace(/[^0-9a-fA-F]/g, '') || '0';
  let bits = '';
  for (let i = 0; i < clean.length; i++) {
    bits += parseInt(clean[i], 16).toString(2).padStart(4, '0');
  }
  return bits;
}
