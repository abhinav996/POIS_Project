/**
 * PA#7 — Merkle-Damgård Transform
 *
 * Generic domain-extension framework:
 *   - Takes any compression function h : {0,1}^(n+b) → {0,1}^n
 *   - Produces hash function for arbitrary-length inputs
 *   - MD-Strengthening padding: M ∥ 1 ∥ 0* ∥ ⟨|M|⟩₆₄
 *
 * Interface: merkleDamgard(message, compressFn, blockSize, stateSize) → digest
 */

/* ═══ MD-Strengthening Padding ═════════════════════════════ */

/**
 * Apply MD-Strengthening padding to a byte array.
 *
 * Scheme: M ∥ 0x80 ∥ 0x00... ∥ ⟨|M| in bits as 64-bit big-endian⟩
 * Result length is a multiple of blockSize bytes.
 *
 * @param {Uint8Array} msgBytes — original message
 * @param {number} blockSize — block size in bytes (b)
 * @returns {Uint8Array} — padded message (multiple of blockSize)
 */
export function mdPad(msgBytes, blockSize) {
  const msgLen = msgBytes.length;
  const msgBits = BigInt(msgLen) * 8n;

  // Need room for: 1 byte (0x80) + padding zeros + 8 bytes (64-bit length)
  const minPadded = msgLen + 1 + 8;
  const totalLen = Math.ceil(minPadded / blockSize) * blockSize;

  const padded = new Uint8Array(totalLen);
  padded.set(msgBytes);

  // Append single 0x80 byte (the "1" bit followed by 7 "0" bits)
  padded[msgLen] = 0x80;

  // Zeros are already there (Uint8Array initialized to 0)

  // Append 64-bit big-endian length at the end
  const lenOffset = totalLen - 8;
  for (let i = 7; i >= 0; i--) {
    padded[lenOffset + (7 - i)] = Number((msgBits >> BigInt(i * 8)) & 0xFFn);
  }

  return padded;
}


/* ═══ Merkle-Damgård Hash ══════════════════════════════════ */

/**
 * Generic Merkle-Damgård hash function.
 *
 * @param {Uint8Array|string} message — input message
 * @param {function} compressFn — h(state, block) → newState
 *   state: Uint8Array(stateSize), block: Uint8Array(blockSize), returns Uint8Array(stateSize)
 * @param {number} blockSize — block size in bytes
 * @param {number} stateSize — chaining value / output size in bytes
 * @param {Uint8Array} [iv] — optional IV (defaults to 0^stateSize)
 * @returns {{ digest: Uint8Array, digestHex: string, intermediates: Array, blocks: number }}
 */
export function merkleDamgard(message, compressFn, blockSize, stateSize, iv) {
  // Convert string to bytes
  const msgBytes = typeof message === 'string'
    ? new Uint8Array([...message].map(c => c.charCodeAt(0)))
    : message;

  // Apply MD-strengthening padding
  const padded = mdPad(msgBytes, blockSize);
  const numBlocks = padded.length / blockSize;

  // IV = 0^stateSize if not specified
  let chain = iv || new Uint8Array(stateSize);
  const intermediates = [];

  for (let i = 0; i < numBlocks; i++) {
    const block = padded.slice(i * blockSize, (i + 1) * blockSize);
    const prevChain = new Uint8Array(chain);
    chain = compressFn(chain, block);
    intermediates.push({
      blockIndex: i,
      blockHex: bytesToHexLocal(block),
      prevChainHex: bytesToHexLocal(prevChain),
      chainHex: bytesToHexLocal(chain),
    });
  }

  return {
    digest: chain,
    digestHex: bytesToHexLocal(chain),
    intermediates,
    blocks: numBlocks,
    paddedLength: padded.length,
    paddedHex: bytesToHexLocal(padded),
  };
}


/* ═══ Toy Compression Function (XOR-based) ═════════════════ */

/**
 * Toy compression function for testing PA#7 in isolation.
 * h(state, block) = XOR-fold block into state size, then XOR with state.
 * NOT secure — only for testing the MD framework.
 *
 * state: 4 bytes, block: 8 bytes → output: 4 bytes
 */
export function toyCompress(state, block) {
  const out = new Uint8Array(state.length);
  for (let i = 0; i < state.length; i++) {
    // XOR state with folded block (fold blockSize down to stateSize)
    let folded = 0;
    for (let j = i; j < block.length; j += state.length) {
      folded ^= block[j];
    }
    // Add a non-linear mixing step to make it less trivially collisible
    out[i] = (state[i] ^ folded ^ ((state[i] * 7 + folded * 13 + 0x5A) & 0xFF)) & 0xFF;
  }
  return out;
}

/**
 * Hash using toy compression (for testing).
 */
export function toyHash(message) {
  return merkleDamgard(message, toyCompress, 8, 4);
}


/* ═══ Collision Propagation Demo ═══════════════════════════ */

/**
 * Demonstrate that a collision in h → collision in H.
 * Find two inputs that collide under toy compression, then show they also collide under full MD.
 */
export function collisionPropagationDemo() {
  // For the toy compression, find a collision by brute force on tiny inputs
  const stateSize = 4;
  const blockSize = 8;
  const iv = new Uint8Array(stateSize);
  const seen = new Map();

  for (let i = 0; i < 65536; i++) {
    // Create a block-sized input
    const block = new Uint8Array(blockSize);
    block[0] = (i >> 8) & 0xFF;
    block[1] = i & 0xFF;

    const result = toyCompress(iv, block);
    const hex = bytesToHexLocal(result);

    if (seen.has(hex)) {
      const prevInput = seen.get(hex);
      return {
        input1: bytesToHexLocal(prevInput),
        input2: bytesToHexLocal(block),
        compressOutput: hex,
        // Now hash full messages through MD
        hash1: merkleDamgard(prevInput, toyCompress, blockSize, stateSize).digestHex,
        hash2: merkleDamgard(block, toyCompress, blockSize, stateSize).digestHex,
        collisionFound: true,
        message: 'Collision in h(compress) ⟹ collision in H(MD). Security of H reduces to security of h.',
      };
    }
    seen.set(hex, block);
  }

  return { collisionFound: false, message: 'No collision found in toy compression (unexpected).' };
}


/* ═══ Local Utility (avoid circular imports) ═══════════════ */

function bytesToHexLocal(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytesLocal(hex) {
  const clean = hex.replace(/\s/g, '');
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.substr(i * 2, 2), 16);
  }
  return bytes;
}

export { bytesToHexLocal, hexToBytesLocal };
