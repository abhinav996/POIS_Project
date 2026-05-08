/**
 * PA#15 — Digital Signatures (RSA-based, Hash-then-Sign)
 *
 * Sign(sk, m): σ = H(m)^d mod N   (always hash before signing)
 * Verify(vk, m, σ): σ^e mod N == H(m)
 *
 * Uses PA#12 RSA for modular exponentiation.
 * Uses PA#8 DLP Hash as H (no SHA-256 or library hash).
 *
 * Also implements:
 *  - Raw RSA signatures (no hash) for demonstrating multiplicative forgery
 *  - EUF-CMA signing oracle game
 */

import { modPowBig, rsaKeygen, modInverse } from './rsa.js';
import { dlpHash } from './dlpHash.js';

/* ═══ Hash Helper ═════════════════════════════════════════ */

/**
 * Hash a message using PA#8 DLP Hash, return BigInt < N.
 */
function hashMessage(message) {
  const result = dlpHash(message);
  const digestBig = BigInt('0x' + result.digestHex);
  return digestBig;
}

/**
 * Hash a message and reduce mod N for RSA signature.
 */
function hashForSig(message, N) {
  const h = hashMessage(message);
  return ((h % N) + N) % N;
}

/* ═══ Key Generation ═════════════════════════════════════ */

/**
 * Generate signature key pair (reuses RSA keygen).
 * vk = (N, e), sk = (N, d, p, q, ...)
 */
export function sigKeygen(bits = 128) {
  const keys = rsaKeygen(bits);
  return {
    vk: keys.pk,    // verification key = (N, e)
    sk: keys.sk,    // signing key = (N, d, ...)
    keys,           // full key object
  };
}

/* ═══ Hash-then-Sign (Secure) ════════════════════════════ */

/**
 * Sign a message: σ = H(m)^d mod N.
 * Always hashes before signing.
 */
export function sign(sk, message) {
  const hm = hashForSig(message, sk.N);
  const sigma = modPowBig(hm, sk.d, sk.N);
  return { sigma, hashHex: hm.toString(16), message };
}

/**
 * Verify a signature: σ^e mod N == H(m).
 */
export function verify(vk, message, sigma) {
  const hm = hashForSig(message, vk.N);
  const check = modPowBig(sigma, vk.e, vk.N);
  const valid = check === hm;
  return {
    valid,
    hashHex: hm.toString(16),
    checkHex: check.toString(16),
    match: valid,
  };
}

/* ═══ Raw RSA Signature (Insecure — No Hash) ════════════ */

/**
 * Raw RSA sign (without hashing): σ = m^d mod N.
 * INSECURE — vulnerable to multiplicative forgery.
 */
export function signRaw(sk, mBigInt) {
  return modPowBig(mBigInt, sk.d, sk.N);
}

/**
 * Raw RSA verify: σ^e mod N == m.
 */
export function verifyRaw(vk, mBigInt, sigma) {
  const check = modPowBig(sigma, vk.e, vk.N);
  return check === mBigInt;
}

/* ═══ Multiplicative Forgery Attack (Task 2) ════════════ */

/**
 * Demonstrate multiplicative homomorphism on raw RSA:
 * σ₁ = m₁^d, σ₂ = m₂^d → σ₁·σ₂ = (m₁·m₂)^d = valid sig on m₁·m₂.
 */
export function multiplicativeForgery(sk, vk, m1 = 42n, m2 = 7n) {
  m1 = BigInt(m1);
  m2 = BigInt(m2);
  const m_product = (m1 * m2) % vk.N;

  // Get valid signatures on m1 and m2
  const sigma1 = signRaw(sk, m1);
  const sigma2 = signRaw(sk, m2);

  // Forge signature on m1*m2 WITHOUT knowing d
  const sigmaForged = (sigma1 * sigma2) % vk.N;

  // Verify the forgery
  const forgedValid = verifyRaw(vk, m_product, sigmaForged);

  // Now show hash-then-sign defeats this
  // H(m1*m2) ≠ H(m1) * H(m2) in general
  const hm1 = hashForSig(m1.toString(), vk.N);
  const hm2 = hashForSig(m2.toString(), vk.N);
  const hProduct = hashForSig(m_product.toString(), vk.N);
  const hashMultiplicative = (hm1 * hm2) % vk.N;
  const hashIsHomomorphic = hashMultiplicative === hProduct;

  return {
    m1: m1.toString(),
    m2: m2.toString(),
    mProduct: m_product.toString(),
    sigma1: sigma1.toString(16).slice(0, 16) + '...',
    sigma2: sigma2.toString(16).slice(0, 16) + '...',
    sigmaForged: sigmaForged.toString(16).slice(0, 16) + '...',
    forgedValid,
    hashIsHomomorphic,
    note: forgedValid
      ? '⚠️ Raw RSA: σ₁·σ₂ is a valid signature on m₁·m₂ — existential forgery!'
      : 'Raw RSA forgery failed (unexpected).',
    hashNote: hashIsHomomorphic
      ? 'Hash IS multiplicatively homomorphic (unexpected — hash is weak).'
      : '✅ Hash-then-sign defeats forgery: H(m₁·m₂) ≠ H(m₁)·H(m₂).',
  };
}

/* ═══ Tamper Demo ════════════════════════════════════════ */

/**
 * Sign, then flip one bit of the message. Verification fails.
 */
export function tamperDemo(sk, vk, message) {
  const { sigma } = sign(sk, message);
  const verifyOriginal = verify(vk, message, sigma);

  // Tamper: flip last character
  const tampered = message.slice(0, -1) +
    String.fromCharCode(message.charCodeAt(message.length - 1) ^ 1);
  const verifyTampered = verify(vk, tampered, sigma);

  return {
    original: message,
    tampered,
    sigma: sigma.toString(16).slice(0, 24) + '...',
    originalValid: verifyOriginal.valid,
    tamperedValid: verifyTampered.valid,
    note: !verifyTampered.valid
      ? '✅ Tampered message correctly rejected — signature integrity holds.'
      : '❌ Tampered message accepted (should not happen).',
  };
}

/* ═══ EUF-CMA Oracle Game (Task 3) ═══════════════════════ */

/**
 * EUF-CMA signing oracle game.
 * Adversary queries oracle up to maxQueries times, then tries to forge.
 */
export function eufCmaGame(sk, vk, maxQueries = 50) {
  const signedMessages = new Set();
  const oracleResponses = [];

  // Adversary queries the signing oracle
  for (let i = 0; i < maxQueries; i++) {
    const m = `oracle_query_${i}_${Math.random().toString(36).slice(2, 6)}`;
    const { sigma } = sign(sk, m);
    signedMessages.add(m);
    oracleResponses.push({
      query: i + 1,
      message: m,
      sigma: sigma.toString(16).slice(0, 16) + '...',
    });
  }

  // Adversary attempts to forge on a new message
  const forgeAttempts = [];
  for (let i = 0; i < 5; i++) {
    const newM = `forged_message_${i}_${Date.now()}`;
    // Without d, adversary generates random sigma
    const randomSigma = BigInt(Math.floor(Math.random() * Number.MAX_SAFE_INTEGER));
    const isValid = verify(vk, newM, randomSigma);
    forgeAttempts.push({
      message: newM,
      sigma: randomSigma.toString(16).slice(0, 16) + '...',
      valid: isValid.valid,
    });
  }

  const anyForged = forgeAttempts.some(a => a.valid);

  return {
    queries: maxQueries,
    oracleResponses: oracleResponses.slice(0, 5), // Show first 5
    forgeAttempts,
    anyForged,
    note: anyForged
      ? '⚠️ Forgery succeeded (should not happen with proper key size).'
      : '✅ All forgery attempts failed — EUF-CMA security holds.',
  };
}

/* ═══ Sign Ciphertext (for PA#17) ═════════════════════════ */

/**
 * Sign an arbitrary string representation of a ciphertext.
 * Used by PA#17 for Encrypt-then-Sign.
 */
export function signCiphertext(sk, ciphertextStr) {
  return sign(sk, ciphertextStr);
}

/**
 * Verify signature on a ciphertext string.
 */
export function verifyCiphertext(vk, ciphertextStr, sigma) {
  return verify(vk, ciphertextStr, sigma);
}
