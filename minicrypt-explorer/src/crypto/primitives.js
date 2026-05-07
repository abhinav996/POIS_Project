/**
 * Minicrypt Clique — Primitive Definitions & Stubs
 *
 * Each primitive has an id, display name, description, the PA number
 * that implements it, and a stub evaluate() returning fixed hex.
 */

export const PRIMITIVES = {
  OWF: {
    id: 'OWF',
    name: 'One-Way Function',
    shortName: 'OWF',
    paNumber: 1,
    implemented: true,
    description: 'A function easy to compute but hard to invert.',
    color: '#d4a017',
  },
  PRG: {
    id: 'PRG',
    name: 'Pseudorandom Generator',
    shortName: 'PRG',
    paNumber: 1,
    implemented: true,
    description: 'Expands a short seed into a longer pseudorandom string.',
    color: '#2e86de',
  },
  OWP: {
    id: 'OWP',
    name: 'One-Way Permutation',
    shortName: 'OWP',
    paNumber: 1,
    implemented: true,
    description: 'A bijective OWF — hard to invert, but a permutation.',
    color: '#10ac84',
  },
  PRF: {
    id: 'PRF',
    name: 'Pseudorandom Function',
    shortName: 'PRF',
    paNumber: 2,
    implemented: true,
    description: 'Keyed function indistinguishable from a random oracle.',
    color: '#6c5ce7',
  },
  PRP: {
    id: 'PRP',
    name: 'Pseudorandom Permutation',
    shortName: 'PRP',
    paNumber: 2,
    implemented: true,
    description: 'Keyed permutation (block cipher) — e.g., AES.',
    color: '#e17055',
  },
  MAC: {
    id: 'MAC',
    name: 'Message Authentication Code',
    shortName: 'MAC',
    paNumber: 5,
    implemented: true,
    description: 'Produces an unforgeable tag for message integrity.',
    color: '#00b894',
  },
  CRHF: {
    id: 'CRHF',
    name: 'Collision-Resistant Hash',
    shortName: 'CRHF',
    paNumber: 8,
    implemented: true,
    description: 'Hash function where finding collisions is computationally hard.',
    color: '#fdcb6e',
  },
  HMAC: {
    id: 'HMAC',
    name: 'Hash-based MAC',
    shortName: 'HMAC',
    paNumber: 10,
    implemented: true,
    description: 'MAC built from a CRHF via double-hash construction.',
    color: '#e84393',
  },
};

/** List of all primitive ids in display order */
export const PRIMITIVE_IDS = ['OWF', 'PRG', 'OWP', 'PRF', 'PRP', 'MAC', 'CRHF', 'HMAC'];

/**
 * Generate a deterministic stub hex output from an input string.
 * Uses a simple hash-like mixing for visual variety — NOT cryptographic.
 */
export function stubHex(input, length = 16) {
  let h = 0x9e3779b9;
  for (let i = 0; i < input.length; i++) {
    h = Math.imul(h ^ input.charCodeAt(i), 0x5bd1e995);
    h ^= h >>> 15;
  }
  let result = '';
  for (let i = 0; i < length; i++) {
    h = Math.imul(h ^ (i + 1), 0x1b873593);
    h ^= h >>> 13;
    const byte = ((h >>> 0) & 0xff).toString(16).padStart(2, '0');
    result += byte;
  }
  return result;
}

/**
 * Evaluate a stub primitive.
 * @param {string} primitiveId — e.g. 'OWF', 'PRG'
 * @param {string} input — hex input string
 * @returns {{ output: string, steps: Array, implemented: boolean }}
 */
export function evaluateStub(primitiveId, input) {
  const prim = PRIMITIVES[primitiveId];
  if (!prim) {
    return { output: '', steps: [], implemented: false, error: `Unknown primitive: ${primitiveId}` };
  }

  const output = stubHex(`${primitiveId}:${input}`, 16);

  return {
    output,
    implemented: prim.implemented,
    paNumber: prim.paNumber,
    steps: [
      {
        label: `${prim.shortName} evaluation`,
        functionName: `${prim.shortName}(x)`,
        inputHex: input || '(empty)',
        outputHex: output,
        implemented: prim.implemented,
        paNumber: prim.paNumber,
      },
    ],
  };
}
