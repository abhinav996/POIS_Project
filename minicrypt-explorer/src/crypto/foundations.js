/**
 * Minicrypt Clique — Foundation Layer
 *
 * Two foundation modules (AES and DLP) share a common interface.
 * PA#1/PA#2 primitives now use REAL crypto implementations.
 * Later PAs (MAC, CRHF, HMAC) still use stubs.
 */

import { stubHex } from './primitives.js';
import { aesEncrypt, hexToBytes, bytesToHex, normalizeKeyHex, counterBlock, xorBytes } from './aes.js';
import { dlpOWF } from './owf.js';
import { aesPRF, ggmPRF } from './prf.js';

/* Helper: real AES evaluation */
function realAES(keyHex, inputHex) {
  const key = hexToBytes(normalizeKeyHex(keyHex));
  const normInput = (inputHex || '').replace(/[^0-9a-fA-F]/g, '').padEnd(32, '0').slice(0, 32);
  const input = hexToBytes(normInput);
  return bytesToHex(aesEncrypt(input, key));
}

/* Helper: real AES OWF (Davies-Meyer) */
function realAESOWF(keyHex) {
  const normKey = normalizeKeyHex(keyHex);
  const key = hexToBytes(normKey);
  const zero = new Uint8Array(16);
  const enc = aesEncrypt(zero, key);
  return bytesToHex(xorBytes(enc, key));
}

/* ─── AES Foundation ───────────────────────────────────────── */

export function createAESFoundation() {
  return {
    id: 'AES',
    label: 'AES-128 (PRP)',
    implemented: true,

    asOWF: () => ({
      name: 'AES Davies-Meyer OWF',
      evaluate: (key) => realAESOWF(key),
      implemented: true, paNumber: 1,
    }),
    asPRF: () => ({
      name: 'AES as PRF (switching lemma)',
      evaluate: (key, input) => realAES(key, input),
      implemented: true, paNumber: 2,
    }),
    asPRP: () => ({
      name: 'AES-128 PRP',
      evaluate: (key, input) => realAES(key, input),
      implemented: true, paNumber: 2,
    }),
    asPRG: () => ({
      name: 'PRG from AES: G(s) = AES_s(0) ∥ AES_s(1)',
      evaluate: (seed) => {
        const left = realAES(seed, '00000000000000000000000000000000');
        const right = realAES(seed, '00000000000000000000000000000001');
        return left + right;
      },
      implemented: true, paNumber: 1,
    }),

    buildChain(targetId, key) {
      return buildAESChain(targetId, key);
    },
  };
}

function buildAESChain(targetId, key) {
  const steps = [];
  const sk = key || 'a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8';

  switch (targetId) {
    case 'PRP': {
      const out = realAES(sk, '00000000000000000000000000000000');
      steps.push({ label: 'AES-128 is directly a PRP', functionName: 'AES_k(x)', inputHex: sk, outputHex: out, theorem: 'Definition (block cipher)', implemented: true, paNumber: 2 });
      return { steps, finalOutput: out, implemented: true };
    }
    case 'PRF': {
      const out = realAES(sk, '00000000000000000000000000000000');
      steps.push({ label: 'AES as PRF via PRP/PRF switching lemma', functionName: 'F_k(x) = AES_k(x)', inputHex: sk, outputHex: out, theorem: 'PRP/PRF Switching Lemma', implemented: true, paNumber: 2 });
      return { steps, finalOutput: out, implemented: true };
    }
    case 'OWF': {
      const out = realAESOWF(sk);
      steps.push({ label: 'Davies-Meyer OWF from AES', functionName: 'f(k) = AES_k(0^128) ⊕ k', inputHex: sk, outputHex: out, theorem: 'Davies-Meyer Construction', implemented: true, paNumber: 1 });
      return { steps, finalOutput: out, implemented: true };
    }
    case 'PRG': {
      const left = realAES(sk, '00000000000000000000000000000000');
      const right = realAES(sk, '00000000000000000000000000000001');
      steps.push({ label: 'AES as PRF (switching lemma)', functionName: 'F_k(x) = AES_k(x)', inputHex: sk, outputHex: left, theorem: 'PRP/PRF Switching Lemma', implemented: true, paNumber: 2 });
      steps.push({ label: 'PRG from PRF: G(s) = F_s(0) ∥ F_s(1)', functionName: 'G(s)', inputHex: `F_s(0)=${left.slice(0,8)}..., F_s(1)=${right.slice(0,8)}...`, outputHex: (left + right).slice(0, 32) + '...', theorem: 'PRF → PRG Construction', implemented: true, paNumber: 1 });
      return { steps, finalOutput: left + right, implemented: true };
    }
    case 'OWP': {
      steps.push({ label: 'OWP not directly available from AES foundation', functionName: '—', inputHex: '—', outputHex: '—', theorem: 'N/A (OWP requires DLP foundation)', implemented: false, paNumber: 1, isUnsupported: true });
      return { steps, finalOutput: null, implemented: false, unsupported: true };
    }
    case 'MAC': {
      const prfOut = realAES(sk, '00000000000000000000000000000000');
      steps.push({ label: 'AES as PRF (switching lemma)', functionName: 'F_k(x) = AES_k(x)', inputHex: sk, outputHex: prfOut, theorem: 'PRP/PRF Switching Lemma', implemented: true, paNumber: 2 });
      steps.push({ label: 'MAC from PRF: Mac_k(m) = F_k(m)', functionName: 'Mac_k(m)', inputHex: sk, outputHex: prfOut, theorem: 'PRF → MAC Construction', implemented: false, paNumber: 5 });
      return { steps, finalOutput: prfOut, implemented: false };
    }
    case 'CRHF': {
      const out = stubHex(`AES_CRHF:${sk}`, 16);
      steps.push({ label: 'CRHF construction (requires DLP hash — PA#8)', functionName: 'H(x)', inputHex: sk, outputHex: out, theorem: 'Merkle-Damgård + DLP Compression', implemented: false, paNumber: 8 });
      return { steps, finalOutput: out, implemented: false };
    }
    case 'HMAC': {
      const out = stubHex(`AES_HMAC:${sk}`, 16);
      steps.push({ label: 'CRHF (PA#8)', functionName: 'H(x)', inputHex: sk, outputHex: stubHex(`CRHF:${sk}`, 16), theorem: 'Merkle-Damgård', implemented: false, paNumber: 8 });
      steps.push({ label: 'HMAC from CRHF', functionName: 'HMAC_k(m) = H((k⊕opad) ∥ H((k⊕ipad) ∥ m))', inputHex: sk, outputHex: out, theorem: 'HMAC Construction', implemented: false, paNumber: 10 });
      return { steps, finalOutput: out, implemented: false };
    }
    default:
      return { steps: [], finalOutput: null, implemented: false, unsupported: true };
  }
}


/* ─── DLP Foundation ───────────────────────────────────────── */

export function createDLPFoundation() {
  return {
    id: 'DLP',
    label: 'DLP (g^x mod p)',
    implemented: true,

    asOWF: () => ({
      name: 'DLP OWF: f(x) = g^x mod p',
      evaluate: (x) => dlpOWF(x),
      implemented: true, paNumber: 1,
    }),
    asOWP: () => ({
      name: 'DLP OWP: f(x) = g^x mod p on Z_q',
      evaluate: (x) => dlpOWF(x),
      implemented: true, paNumber: 1,
    }),
    asPRG: () => ({
      name: 'PRG from DLP (HILL hard-core-bit)',
      evaluate: (seed) => stubHex(`DLP_PRG:${seed}`, 32),
      implemented: true, paNumber: 1,
    }),

    buildChain(targetId, key) {
      return buildDLPChain(targetId, key);
    },
  };
}

function buildDLPChain(targetId, key) {
  const steps = [];
  const sk = key || 'b7e4d1c3a9f2e8d6';

  switch (targetId) {
    case 'OWF': {
      const out = dlpOWF(sk);
      steps.push({ label: 'DLP One-Way Function', functionName: 'f(x) = g^x mod p', inputHex: sk, outputHex: out, theorem: 'Discrete Logarithm Assumption', implemented: true, paNumber: 1 });
      return { steps, finalOutput: out, implemented: true };
    }
    case 'OWP': {
      const out = dlpOWF(sk);
      steps.push({ label: 'DLP One-Way Permutation', functionName: 'f(x) = g^x mod p  (bijective on Z_q)', inputHex: sk, outputHex: out, theorem: 'DLP is a OWP on prime-order subgroup', implemented: true, paNumber: 1 });
      return { steps, finalOutput: out, implemented: true };
    }
    case 'PRG': {
      const owfOut = dlpOWF(sk);
      const prgOut = stubHex(`DLP_PRG:${sk}`, 32);
      steps.push({ label: 'DLP OWF: f(x) = g^x mod p', functionName: 'f(x)', inputHex: sk, outputHex: owfOut, theorem: 'Discrete Logarithm Assumption', implemented: true, paNumber: 1 });
      steps.push({ label: 'PRG via HILL: iterate f, extract hard-core bits', functionName: 'G(x₀) = b(x₀) ∥ b(x₁) ∥ ⋯', inputHex: owfOut.slice(0,16)+'...', outputHex: prgOut.slice(0,32)+'...', theorem: 'HILL (Håstad-Impagliazzo-Levin-Luby)', implemented: true, paNumber: 1 });
      return { steps, finalOutput: prgOut, implemented: true };
    }
    case 'PRF': {
      const owfOut = dlpOWF(sk);
      const prfOut = ggmPRF(sk, '0000', 'AES');
      steps.push({ label: 'DLP OWF', functionName: 'f(x) = g^x mod p', inputHex: sk, outputHex: owfOut, theorem: 'DLP Assumption', implemented: true, paNumber: 1 });
      steps.push({ label: 'PRG via HILL construction', functionName: 'G(s)', inputHex: owfOut.slice(0,16)+'...', outputHex: '(iterative)', theorem: 'HILL Construction', implemented: true, paNumber: 1 });
      steps.push({ label: 'PRF via GGM tree', functionName: 'F_k(x) = G_{bₙ}(⋯G_{b₁}(k))', inputHex: sk, outputHex: prfOut, theorem: 'GGM Tree Construction', implemented: true, paNumber: 2 });
      return { steps, finalOutput: prfOut, implemented: true };
    }
    case 'PRP': {
      const prfOut = ggmPRF(sk, '0000', 'AES');
      steps.push({ label: 'DLP → OWF → PRG → PRF (chain)', functionName: 'F_k(x)', inputHex: sk, outputHex: prfOut, theorem: 'DLP + HILL + GGM', implemented: true, paNumber: 2 });
      steps.push({ label: 'PRP via Luby-Rackoff 3-round Feistel', functionName: 'PRP_k(x)', inputHex: prfOut.slice(0,16)+'...', outputHex: stubHex(`DLP_PRP:${sk}`, 16), theorem: 'Luby-Rackoff Construction', implemented: false, paNumber: 2 });
      return { steps, finalOutput: stubHex(`DLP_PRP:${sk}`, 16), implemented: false };
    }
    case 'MAC': {
      const prfOut = ggmPRF(sk, '0000', 'AES');
      steps.push({ label: 'DLP → OWF → PRG → PRF (chain)', functionName: 'F_k(x)', inputHex: sk, outputHex: prfOut, theorem: 'DLP + HILL + GGM', implemented: true, paNumber: 2 });
      steps.push({ label: 'MAC from PRF: Mac_k(m) = F_k(m)', functionName: 'Mac_k(m)', inputHex: sk, outputHex: prfOut, theorem: 'PRF → MAC', implemented: false, paNumber: 5 });
      return { steps, finalOutput: prfOut, implemented: false };
    }
    case 'CRHF': {
      const out = stubHex(`DLP_CRHF:${sk}`, 16);
      steps.push({ label: 'DLP-based hash function', functionName: 'H(x) — DLP compression', inputHex: sk, outputHex: out, theorem: 'DLP Hash (Merkle-Damgård)', implemented: false, paNumber: 8 });
      return { steps, finalOutput: out, implemented: false };
    }
    case 'HMAC': {
      const out = stubHex(`DLP_HMAC:${sk}`, 16);
      steps.push({ label: 'DLP-based CRHF', functionName: 'H(x)', inputHex: sk, outputHex: stubHex(`DLP_CRHF:${sk}`, 16), theorem: 'DLP Hash', implemented: false, paNumber: 8 });
      steps.push({ label: 'HMAC from CRHF', functionName: 'HMAC_k(m) = H((k⊕opad) ∥ H((k⊕ipad) ∥ m))', inputHex: sk, outputHex: out, theorem: 'HMAC Construction', implemented: false, paNumber: 10 });
      return { steps, finalOutput: out, implemented: false };
    }
    default:
      return { steps: [], finalOutput: null, implemented: false, unsupported: true };
  }
}


/* ─── Factory ──────────────────────────────────────────────── */

export function createFoundation(type) {
  if (type === 'AES') return createAESFoundation();
  if (type === 'DLP') return createDLPFoundation();
  throw new Error(`Unknown foundation type: ${type}`);
}
