/**
 * PA#8 — DLP-Based Collision-Resistant Hash Function (CRHF)
 *
 * Compression function: h(x, y) = g^x · ĥ^y mod p
 *   where ĥ = g^α for unknown α (DLP hard).
 *
 * Full CRHF: Plug DLP compression into PA#7 Merkle-Damgård.
 *
 * Collision finding a collision ⟹ solving DLP.
 */

import { DLP_P, DLP_G, DLP_Q, modPow } from './owf.js';
import { merkleDamgard, bytesToHexLocal, hexToBytesLocal } from './merkleDamgard.js';

/* ═══ Group Setup ══════════════════════════════════════════ */

/**
 * DLP parameters for the CRHF.
 * Uses verified safe prime from PA#1: p = 4294965887, q = 2147482943 (both prime).
 * g = 3 generates the order-q subgroup.
 * ĥ = g^α for a fixed α (pretend α is unknown — DLP-hard to recover).
 */
const CRHF_P = DLP_P;          // safe prime modulus
const CRHF_G = DLP_G;          // generator of order-q subgroup
const CRHF_Q = DLP_Q;          // prime subgroup order (q is prime → Fermat inverse works)

// ĥ = g^α mod p where α was randomly chosen and discarded
// For the demo, we use a fixed α value (pretend it's unknown)
const ALPHA = 0xDEADBEEFn % CRHF_Q;  // "unknown" discrete log
const CRHF_H = modPow(CRHF_G, ALPHA, CRHF_P); // ĥ = g^α

export { CRHF_P, CRHF_G, CRHF_Q, CRHF_H };


/* ═══ DLP Compression Function ═════════════════════════════ */

/**
 * DLP compression function: h(x, y) = g^x · ĥ^y mod p
 *
 * @param {bigint} x — first input (∈ Z_q)
 * @param {bigint} y — second input (∈ Z_q)
 * @returns {bigint} — group element (mod p)
 */
export function dlpCompress(x, y) {
  const xMod = ((x % CRHF_Q) + CRHF_Q) % CRHF_Q;
  const yMod = ((y % CRHF_Q) + CRHF_Q) % CRHF_Q;
  const gx = modPow(CRHF_G, xMod, CRHF_P);
  const hy = modPow(CRHF_H, yMod, CRHF_P);
  return (gx * hy) % CRHF_P;
}

/**
 * Simplified DLP compression for Merkle-Damgård integration.
 * h(x, y) = g^(x+y) mod p  (when ĥ = g, i.e., α = 1 in simplified form)
 *
 * For the MD framework: state = x (chaining value), block = y (message block)
 * Both are interpreted as integers mod q.
 *
 * @param {Uint8Array} state — chaining value (stateSize bytes)
 * @param {Uint8Array} block — message block (blockSize bytes)
 * @returns {Uint8Array} — new chaining value (stateSize bytes)
 */
export function dlpCompressMD(state, block) {
  // Convert state and block to BigInt
  const x = bytesToBigInt(state) % CRHF_Q;
  const y = bytesToBigInt(block) % CRHF_Q;

  // h(x, y) = g^x · ĥ^y mod p
  const result = dlpCompress(x, y);

  // Convert back to fixed-size byte array (stateSize bytes)
  return bigIntToBytes(result, state.length);
}


/* ═══ Full CRHF: DLP Hash via Merkle-Damgård ═══════════════ */

// Configuration
const DLP_STATE_SIZE = 4;  // 4 bytes = 32-bit chaining value
const DLP_BLOCK_SIZE = 8;  // 8 bytes per block

/**
 * DLP_Hash(message) → digest
 *
 * Full collision-resistant hash:
 *   Merkle-Damgård(message, dlpCompressMD, blockSize=8, stateSize=4)
 *
 * @param {string|Uint8Array} message
 * @param {number} [outputBits] — optional truncation for birthday demo
 * @returns {{ digestHex, digest, intermediates, blocks }}
 */
export function dlpHash(message, outputBits) {
  const result = merkleDamgard(message, dlpCompressMD, DLP_BLOCK_SIZE, DLP_STATE_SIZE);

  if (outputBits && outputBits < DLP_STATE_SIZE * 8) {
    // Truncate for birthday attack demo
    const truncBytes = Math.ceil(outputBits / 8);
    const truncated = result.digest.slice(0, truncBytes);
    // Mask last byte if outputBits is not byte-aligned
    const extraBits = outputBits % 8;
    if (extraBits > 0) {
      truncated[truncBytes - 1] &= (0xFF << (8 - extraBits)) & 0xFF;
    }
    return {
      ...result,
      truncatedHex: bytesToHexLocal(truncated),
      truncatedBits: outputBits,
    };
  }

  return result;
}


/* ═══ Birthday Attack: Collision Finder ════════════════════ */

/**
 * Brute-force collision finder for tiny parameters.
 * Run with outputBits ≈ 16 to find collisions quickly.
 *
 * @param {number} outputBits — truncated output bit length
 * @param {number} maxTrials — maximum attempts
 * @param {function} [progressCb] — optional callback(count)
 * @returns {{ found, input1, input2, hash, evaluations, ratio }}
 */
export function birthdayCollisionFinder(outputBits = 16, maxTrials = 100000, progressCb) {
  const seen = new Map();
  const target = Math.ceil(1.2 * Math.pow(2, outputBits / 2));
  const trials = Math.min(maxTrials, target * 4);

  for (let i = 0; i < trials; i++) {
    // Random input string
    const input = `msg_${i}_${Math.random().toString(36).slice(2, 10)}`;
    const result = dlpHash(input, outputBits);
    const truncHex = result.truncatedHex || result.digestHex;

    if (seen.has(truncHex)) {
      const prevInput = seen.get(truncHex);
      if (prevInput !== input) {
        return {
          found: true,
          input1: prevInput,
          input2: input,
          hash: truncHex,
          evaluations: i + 1,
          expected: Math.round(Math.pow(2, outputBits / 2)),
          ratio: ((i + 1) / Math.pow(2, outputBits / 2)).toFixed(2),
          message: `Collision found after ${i + 1} evaluations (expected ≈ ${Math.round(Math.pow(2, outputBits / 2))}). Ratio: ${((i + 1) / Math.pow(2, outputBits / 2)).toFixed(2)}`,
        };
      }
    }
    seen.set(truncHex, input);

    if (progressCb && i % 50 === 0) progressCb(i + 1);
  }

  return {
    found: false,
    evaluations: trials,
    message: `No collision found after ${trials} evaluations.`,
  };
}


/* ═══ Integration Tests ════════════════════════════════════ */

/**
 * Run integration tests: hash 5 messages of different lengths.
 */
export function runIntegrationTests() {
  const messages = [
    '',
    'A',
    'Hello',
    'The quick brown fox jumps over the lazy dog',
    'AAAAAAAAAAAAAAAA'.repeat(10),
  ];

  const results = messages.map(msg => {
    const result = dlpHash(msg);
    return {
      message: msg.length > 40 ? msg.slice(0, 40) + '...' : msg || '(empty)',
      msgLength: msg.length,
      digestHex: result.digestHex,
      blocks: result.blocks,
    };
  });

  // Check all distinct
  const digests = results.map(r => r.digestHex);
  const allDistinct = new Set(digests).size === digests.length;

  // Check consistent output length
  const outputLengths = new Set(results.map(r => r.digestHex.length));
  const consistentLength = outputLengths.size === 1;

  return {
    results,
    allDistinct,
    consistentLength,
    outputLength: results[0].digestHex.length,
    pass: allDistinct && consistentLength,
    message: allDistinct && consistentLength
      ? `All ${results.length} messages produce distinct, consistent-length (${results[0].digestHex.length} hex chars) digests.`
      : 'TEST FAILED: Duplicate or inconsistent outputs detected.',
  };
}


/* ═══ Collision Resistance Proof Sketch ════════════════════ */

/**
 * Demonstrate that collision ⟹ DLP solution.
 * If (x,y) ≠ (x',y') but h(x,y) = h(x',y'):
 *   g^x · ĥ^y = g^x' · ĥ^y'
 *   ⟹ g^(x-x') = ĥ^(y'-y)
 *   ⟹ log_g(ĥ) = (x-x') / (y'-y) mod q
 */
export function collisionImpliesDLP() {
  // Demonstrate with known α
  const x1 = 42n, y1 = 100n;
  const x2 = 42n + ALPHA * 5n, y2 = 100n - 5n; // engineered collision
  // Reduce mod q
  const x1m = x1 % CRHF_Q, y1m = y1 % CRHF_Q;
  const x2m = ((x2 % CRHF_Q) + CRHF_Q) % CRHF_Q;
  const y2m = ((y2 % CRHF_Q) + CRHF_Q) % CRHF_Q;

  const h1 = dlpCompress(x1m, y1m);
  const h2 = dlpCompress(x2m, y2m);

  // Recover α from collision
  const dx = ((x1m - x2m) % CRHF_Q + CRHF_Q) % CRHF_Q;
  const dy = ((y2m - y1m) % CRHF_Q + CRHF_Q) % CRHF_Q;
  // α = dx / dy mod q = dx · dy^(-1) mod q
  // Fermat's little theorem: a^(q-2) ≡ a^(-1) mod q (valid because q is prime)
  const dyInv = modPow(dy, CRHF_Q - 2n, CRHF_Q);
  const recoveredAlpha = (dx * dyInv) % CRHF_Q;

  return {
    x1: x1m.toString(), y1: y1m.toString(),
    x2: x2m.toString(), y2: y2m.toString(),
    h1: h1.toString(16), h2: h2.toString(16),
    collide: h1 === h2,
    recoveredAlpha: recoveredAlpha.toString(),
    actualAlpha: ALPHA.toString(),
    alphaMatch: recoveredAlpha === ALPHA,
    message: recoveredAlpha === ALPHA
      ? 'Collision → recovered α = log_g(ĥ). Finding a collision solves DLP!'
      : 'Alpha recovery failed (unexpected).',
  };
}


/* ═══ Utility ══════════════════════════════════════════════ */

function bytesToBigInt(bytes) {
  let result = 0n;
  for (let i = 0; i < bytes.length; i++) {
    result = (result << 8n) | BigInt(bytes[i]);
  }
  return result;
}

function bigIntToBytes(n, length) {
  const bytes = new Uint8Array(length);
  let val = n;
  for (let i = length - 1; i >= 0; i--) {
    bytes[i] = Number(val & 0xFFn);
    val >>= 8n;
  }
  return bytes;
}
