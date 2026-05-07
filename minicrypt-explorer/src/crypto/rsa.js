/**
 * PA#12 — Textbook RSA & PKCS#1 v1.5
 * PA#13 — Miller-Rabin Primality Testing (utility)
 *
 * Key Generation: Choose primes p,q; N=p·q; φ=(p-1)(q-1); e=65537; d=e⁻¹ mod φ
 * Textbook RSA:   Enc(m)=m^e mod N, Dec(c)=c^d mod N
 * PKCS#1 v1.5:    Pad m, then apply textbook RSA
 *
 * Uses BigInt throughout for arbitrary-precision arithmetic.
 */

/* ═══ Modular Arithmetic Utilities ═════════════════════════ */

/**
 * Fast modular exponentiation (square-and-multiply).
 * Implemented from scratch — no library pow.
 */
export function modPowBig(base, exp, m) {
  if (m === 1n) return 0n;
  let result = 1n;
  base = ((base % m) + m) % m;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % m;
    exp >>= 1n;
    base = (base * base) % m;
  }
  return result;
}

/**
 * Extended Euclidean Algorithm.
 * Returns { gcd, x, y } such that a·x + b·y = gcd(a,b).
 */
export function extGCD(a, b) {
  if (a === 0n) return { gcd: b, x: 0n, y: 1n };
  const { gcd, x: x1, y: y1 } = extGCD(b % a, a);
  return { gcd, x: y1 - (b / a) * x1, y: x1 };
}

/**
 * Modular multiplicative inverse: a⁻¹ mod m.
 * Uses extended Euclidean algorithm.
 */
export function modInverse(a, m) {
  const { gcd, x } = extGCD(((a % m) + m) % m, m);
  if (gcd !== 1n) throw new Error(`No inverse: gcd(${a}, ${m}) = ${gcd}`);
  return ((x % m) + m) % m;
}


/* ═══ PA#13 — Miller-Rabin Primality Test ══════════════════ */

/**
 * Miller-Rabin primality test.
 * @param {bigint} n — number to test
 * @param {number} k — number of rounds (default 40)
 * @returns {'PROBABLY_PRIME' | 'COMPOSITE'}
 */
export function millerRabin(n, k = 40) {
  if (n < 2n) return 'COMPOSITE';
  if (n === 2n || n === 3n) return 'PROBABLY_PRIME';
  if (n % 2n === 0n) return 'COMPOSITE';

  // Write n-1 = 2^s · d with d odd
  let s = 0n;
  let d = n - 1n;
  while (d % 2n === 0n) {
    d /= 2n;
    s++;
  }

  // k rounds of testing
  for (let i = 0; i < k; i++) {
    // Random a in [2, n-2]
    const a = randomBigInt(2n, n - 2n);
    let x = modPowBig(a, d, n);

    if (x === 1n || x === n - 1n) continue;

    let cont = false;
    for (let r = 1n; r < s; r++) {
      x = (x * x) % n;
      if (x === n - 1n) { cont = true; break; }
    }
    if (cont) continue;

    return 'COMPOSITE';
  }

  return 'PROBABLY_PRIME';
}

/**
 * isPrime convenience wrapper.
 */
export function isPrime(n) {
  return millerRabin(typeof n === 'bigint' ? n : BigInt(n), 40) === 'PROBABLY_PRIME';
}

/**
 * Generate a random BigInt in [lo, hi].
 */
function randomBigInt(lo, hi) {
  const range = hi - lo + 1n;
  const rangeNum = Number(range);
  if (rangeNum <= Number.MAX_SAFE_INTEGER) {
    return lo + BigInt(Math.floor(Math.random() * rangeNum));
  }
  // For large ranges, build from random bytes
  const bits = range.toString(2).length;
  const bytes = Math.ceil(bits / 8);
  let result;
  do {
    let hex = '';
    for (let i = 0; i < bytes; i++) {
      hex += Math.floor(Math.random() * 256).toString(16).padStart(2, '0');
    }
    result = BigInt('0x' + hex) % range;
  } while (result < 0n);
  return lo + result;
}

/**
 * Generate a random probable prime of the given bit length.
 * @param {number} bits
 * @returns {{ prime: bigint, candidates: number }}
 */
export function genPrime(bits) {
  let candidates = 0;
  while (true) {
    candidates++;
    // Generate random odd number with MSB and LSB set
    let hex = '';
    const bytes = Math.ceil(bits / 8);
    for (let i = 0; i < bytes; i++) {
      hex += Math.floor(Math.random() * 256).toString(16).padStart(2, '0');
    }
    let n = BigInt('0x' + hex);
    // Set MSB
    n |= (1n << BigInt(bits - 1));
    // Set LSB (odd)
    n |= 1n;
    // Trim to exact bit length
    const mask = (1n << BigInt(bits)) - 1n;
    n &= mask;
    n |= (1n << BigInt(bits - 1)); // re-set MSB after mask

    if (millerRabin(n, 40) === 'PROBABLY_PRIME') {
      return { prime: n, candidates };
    }
  }
}

/**
 * Carmichael number demo: show 561 passes Fermat but fails Miller-Rabin.
 */
export function carmichaelDemo() {
  const n = 561n;
  // Fermat test: check a^(n-1) ≡ 1 mod n for several bases
  const fermatBases = [2n, 3n, 5n, 7n, 11n, 13n];
  const fermatResults = fermatBases.map(a => {
    const result = modPowBig(a, n - 1n, n);
    return { base: Number(a), result: Number(result), passes: result === 1n };
  });

  const mrResult = millerRabin(n, 10);

  return {
    n: 561,
    fermatResults,
    fermatPasses: fermatResults.filter(r => r.passes).length,
    millerRabinResult: mrResult,
    note: '561 = 3 × 11 × 17 is the smallest Carmichael number. It fools Fermat but not Miller-Rabin.',
  };
}


/* ═══ RSA Key Generation ═══════════════════════════════════ */

/**
 * RSA Key Generation.
 * @param {number} bits — total modulus bit length (e.g. 512)
 * @returns {{ pk, sk, p, q, N, phi, e, d, dp, dq, qInv, genTimeMs }}
 */
export function rsaKeygen(bits = 512) {
  const halfBits = Math.floor(bits / 2);
  const start = performance.now();

  const { prime: p, candidates: pc } = genPrime(halfBits);
  const { prime: q, candidates: qc } = genPrime(halfBits);

  const N = p * q;
  const phi = (p - 1n) * (q - 1n);
  const e = 65537n;

  // Ensure gcd(e, φ) = 1
  const { gcd } = extGCD(e, phi);
  if (gcd !== 1n) {
    // Regenerate (extremely unlikely with e=65537)
    return rsaKeygen(bits);
  }

  const d = modInverse(e, phi);

  // CRT components for PA#14
  const dp = d % (p - 1n);
  const dq = d % (q - 1n);
  const qInv = modInverse(q, p);

  const genTimeMs = performance.now() - start;

  return {
    pk: { N, e },
    sk: { N, d, p, q, dp, dq, qInv },
    p, q, N, phi, e, d, dp, dq, qInv,
    pCandidates: pc,
    qCandidates: qc,
    genTimeMs: genTimeMs.toFixed(1),
  };
}


/* ═══ Textbook RSA ═════════════════════════════════════════ */

/**
 * Textbook RSA Encrypt: C = M^e mod N
 */
export function rsaEncrypt(pk, mBigInt) {
  return modPowBig(mBigInt, pk.e, pk.N);
}

/**
 * Textbook RSA Decrypt: M = C^d mod N
 */
export function rsaDecrypt(sk, cBigInt) {
  return modPowBig(cBigInt, sk.d, sk.N);
}

/**
 * Convert a string message to BigInt for RSA.
 */
export function msgToBigInt(msg) {
  let hex = '';
  for (let i = 0; i < msg.length; i++) {
    hex += msg.charCodeAt(i).toString(16).padStart(2, '0');
  }
  return BigInt('0x' + (hex || '0'));
}

/**
 * Convert a BigInt back to string message.
 */
export function bigIntToMsg(n) {
  let hex = n.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  let msg = '';
  for (let i = 0; i < hex.length; i += 2) {
    const code = parseInt(hex.slice(i, i + 2), 16);
    if (code > 0) msg += String.fromCharCode(code);
  }
  return msg;
}


/* ═══ PKCS#1 v1.5 Padding ═════════════════════════════════ */

/**
 * PKCS#1 v1.5 Encrypt.
 * EM = 0x00 ∥ 0x02 ∥ PS ∥ 0x00 ∥ m
 */
export function pkcs15Encrypt(pk, msgBytes) {
  const k = Math.ceil(pk.N.toString(16).length / 2); // modulus byte length
  const mLen = msgBytes.length;
  if (mLen > k - 11) throw new Error(`Message too long: ${mLen} > ${k - 11}`);

  // Build EM
  const em = new Uint8Array(k);
  em[0] = 0x00;
  em[1] = 0x02;

  // PS: random nonzero bytes, at least 8 bytes
  const psLen = k - mLen - 3;
  for (let i = 0; i < psLen; i++) {
    let b = 0;
    while (b === 0) b = Math.floor(Math.random() * 256);
    em[2 + i] = b;
  }
  em[2 + psLen] = 0x00; // separator
  em.set(msgBytes, 3 + psLen);

  // Convert EM to BigInt
  let hex = '';
  for (const byte of em) hex += byte.toString(16).padStart(2, '0');
  const emBig = BigInt('0x' + hex);

  // RSA encrypt
  const c = rsaEncrypt(pk, emBig);

  return { c, em, psHex: Array.from(em.slice(2, 2 + psLen)).map(b => b.toString(16).padStart(2, '0')).join('') };
}

/**
 * PKCS#1 v1.5 Decrypt.
 */
export function pkcs15Decrypt(sk, c) {
  const emBig = rsaDecrypt(sk, c);
  const k = Math.ceil(sk.N.toString(16).length / 2);
  let hex = emBig.toString(16).padStart(k * 2, '0');

  // Parse EM
  const em = new Uint8Array(k);
  for (let i = 0; i < k; i++) {
    em[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }

  // Validate: 0x00 ∥ 0x02 ∥ PS(≥8, nonzero) ∥ 0x00 ∥ m
  if (em[0] !== 0x00 || em[1] !== 0x02) {
    return { message: null, valid: false, reason: 'Invalid header: expected 0x00 0x02' };
  }

  // Find separator 0x00 after at least 8 PS bytes
  let sepIdx = -1;
  for (let i = 10; i < k; i++) { // minimum 8 PS bytes → separator at index 10+
    if (em[i] === 0x00) { sepIdx = i; break; }
  }

  if (sepIdx < 0) {
    return { message: null, valid: false, reason: 'No separator found' };
  }

  const msgBytes = em.slice(sepIdx + 1);
  let msg = '';
  for (const byte of msgBytes) {
    if (byte > 0) msg += String.fromCharCode(byte);
  }

  return { message: msg, msgBytes, valid: true, em };
}


/* ═══ Determinism Attack Demo ══════════════════════════════ */

/**
 * Show that textbook RSA is deterministic, PKCS#1 v1.5 is not.
 */
export function determinismAttack(pk, sk, message) {
  const mBig = msgToBigInt(message);

  // Check message fits in modulus
  if (mBig >= pk.N) {
    return { error: 'Message too large for this modulus. Use shorter message or larger key.' };
  }

  // Textbook: encrypt twice
  const c1_text = rsaEncrypt(pk, mBig);
  const c2_text = rsaEncrypt(pk, mBig);
  const textbookIdentical = c1_text === c2_text;

  // PKCS#1 v1.5: encrypt twice (only if modulus is large enough)
  const k = Math.ceil(pk.N.toString(16).length / 2);
  const msgBytes = new Uint8Array([...message].map(c => c.charCodeAt(0)));
  let pkcs15;

  if (msgBytes.length > k - 11) {
    pkcs15 = {
      c1: '—', c2: '—', ps1: '—', ps2: '—', identical: false,
      note: `⚠️ Key too small for PKCS#1 v1.5 (need ≥ ${msgBytes.length + 11} byte modulus). Increase key size to ≥ ${(msgBytes.length + 11) * 8} bits.`,
      tooSmall: true,
    };
  } else {
    const enc1 = pkcs15Encrypt(pk, msgBytes);
    const enc2 = pkcs15Encrypt(pk, msgBytes);
    const pkcsIdentical = enc1.c === enc2.c;
    pkcs15 = {
      c1: enc1.c.toString(16).slice(0, 32) + '...',
      c2: enc2.c.toString(16).slice(0, 32) + '...',
      ps1: enc1.psHex.slice(0, 16) + '...',
      ps2: enc2.psHex.slice(0, 16) + '...',
      identical: pkcsIdentical,
      note: pkcsIdentical
        ? 'Identical (should not happen with proper randomness).'
        : '✅ Different ciphertexts: PKCS#1 v1.5 randomized padding prevents determinism.',
    };
  }

  return {
    message,
    textbook: {
      c1: c1_text.toString(16).slice(0, 32) + '...',
      c2: c2_text.toString(16).slice(0, 32) + '...',
      identical: textbookIdentical,
      note: textbookIdentical
        ? '⚠️ Identical ciphertexts: plaintext leaked! Textbook RSA is deterministic.'
        : 'Different (unexpected for textbook RSA).',
    },
    pkcs15,
  };
}


/* ═══ Bleichenbacher Padding Oracle (Simplified) ═══════════ */

/**
 * Simplified Bleichenbacher padding oracle demo.
 * Shows the oracle concept: reveal only whether decrypted EM starts with 0x00 0x02.
 */
export function bleichenbacherDemo(sk, pk) {
  // Encrypt a test message
  const msgBytes = new Uint8Array([0x48, 0x65, 0x6c, 0x6c, 0x6f]); // "Hello"
  const { c } = pkcs15Encrypt(pk, msgBytes);

  // The oracle
  const oracle = (ciphertext) => {
    const emBig = rsaDecrypt(sk, ciphertext);
    const k = Math.ceil(sk.N.toString(16).length / 2);
    const hex = emBig.toString(16).padStart(k * 2, '0');
    // Check first two bytes
    return hex.slice(0, 2) === '00' && hex.slice(2, 4) === '02';
  };

  // Demo: test original → valid, random → mostly invalid
  const validResult = oracle(c);

  let invalidCount = 0;
  const testCount = 20;
  for (let i = 0; i < testCount; i++) {
    const randomC = randomBigInt(2n, pk.N - 1n);
    if (!oracle(randomC)) invalidCount++;
  }

  return {
    originalValid: validResult,
    randomInvalidRate: `${invalidCount}/${testCount}`,
    note: `Original ciphertext passes oracle (valid PKCS#1 v1.5). Random ciphertexts: ${invalidCount}/${testCount} fail. An attacker can use adaptive queries to narrow the plaintext range.`,
  };
}
