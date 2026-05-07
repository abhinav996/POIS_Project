# Minicrypt Clique Explorer — Testing Guide

## Quick Start

```bash
# 1. Navigate to the project directory
cd minicrypt-explorer

# 2. Install dependencies (first time only)
npm install

# 3. Start the dev server
npm run dev
```

The app launches at **http://localhost:5173/**. All 20 PAs are accessible via the tab bar at the top.

---

## Tab Navigation

The app has a horizontal tab bar with all PA tabs. Click any tab to switch:

| Row | Tabs |
|-----|------|
| Row 1 | Clique Explorer · PA#1 — OWF & PRG · PA#2 — GGM PRF · PA#3 — CPA Enc · PA#4 — Modes · PA#5 — MACs |
| Row 2 | PA#6 — CCA · PA#7 — MD · PA#8 — CRHF · PA#9 — Birthday · PA#10 — HMAC · PA#11 — DH · PA#12 — RSA |
| Row 3 | PA#13 — Primes · PA#14 — CRT · PA#15 — Sigs · PA#16 — ElGamal · PA#17 — CCA · PA#18 — OT · PA#19 — AND · PA#20 — MPC |

---

## Testing Each PA

### Clique Explorer (Part 0)

**Tab:** `Clique Explorer`

1. **Foundation Toggle** — Click `AES-128 (PRP)` or `DLP (gˣ mod p)` at the top to switch foundations
2. **Build Panel** — Shows source primitive and data flow
3. **Reduce Panel** — Select different reductions (OWF→PRG→PRF→PRP etc.) and see concrete data flowing through
4. **Direction Toggle** — Switch between "Build Up" and "Reduce Down" to see the clique from both perspectives
5. **Proof Panel** — Shows the security reduction proof for the currently selected reduction

✅ **Verify:** Both foundations produce valid OWF/PRG/PRF outputs. Switching foundations changes all downstream data.

---

### PA#1 — OWF & PRG

**Tab:** `PA#1 — OWF & PRG`

1. Click **"Generate Key"** — generates a random 128-bit key
2. **OWF Test** — enter a plaintext and see AES-based OWF output
3. **PRG Expansion** — see the seed expand into a longer pseudorandom string via the G(s) = (AES_s(0) || AES_s(1)) construction
4. **Visualization** — PRG output shown as bit-level expansion with color-coded blocks

✅ **Verify:** PRG output is deterministic for the same seed. Different seeds produce different outputs.

---

### PA#2 — GGM PRF

**Tab:** `PA#2 — GGM PRF`

1. **Generate a PRF key** — click to generate
2. **Evaluate PRF** — enter an input x to see F_k(x)
3. **GGM Tree View** — shows the binary tree traversal: for each bit of x, the PRG output is split (left/right) and the corresponding half is used as the next seed
4. **Multiple evaluations** — try different inputs to see the tree paths diverge

✅ **Verify:** Same (key, input) always produces the same output. The GGM tree shows correct binary path traversal.

---

### PA#3 — CPA Encryption

**Tab:** `PA#3 — CPA Enc`

1. **CPA-Secure Encryption** — encrypt a message using PRF-based encryption (r, F_k(r) ⊕ m)
2. **Decrypt** — verify decryption recovers the original message
3. **Re-encrypt** — encrypt the same message again; observe a different ciphertext (randomized)
4. **IND-CPA Game** — run the distinguishing game; adversary advantage should be ≈ 0

✅ **Verify:** Same plaintext encrypts to different ciphertexts. Decryption always recovers the original. IND-CPA advantage ≈ 0.

---

### PA#4 — Block Cipher Modes

**Tab:** `PA#4 — Modes`

1. **Mode selector** — choose ECB, CBC, or CTR mode
2. **Encrypt/Decrypt** — enter plaintext and see the encrypted blocks
3. **ECB Visualization** — shows the penguin problem (identical blocks → identical ciphertext)
4. **CBC/CTR** — shows IV/nonce-based randomization eliminating block patterns
5. **Animated step-through** — watch each block get processed

✅ **Verify:** ECB shows repeating patterns for repeating input blocks. CBC and CTR do not. All modes decrypt correctly.

---

### PA#5 — MACs

**Tab:** `PA#5 — MACs`

1. **Generate MAC key** — click to generate
2. **Tag a message** — enter a message and click "Tag" to produce MAC tag using PRF
3. **Verify** — click "Verify" to check the tag. Should show ✅ VALID
4. **Tamper** — click "Tamper" to modify the message; verification should show ❌ INVALID
5. **UF-CMA Game** — run the forgery game; all forgery attempts should fail

✅ **Verify:** Tampered messages always fail verification. Forgery attempts are rejected.

---

### PA#6 — CCA Encryption

**Tab:** `PA#6 — CCA`

1. **Encrypt-then-MAC** — see the CCA-secure construction: Enc(m) produces (c, tag)
2. **Decrypt** — verify decryption works
3. **Tamper test** — modify ciphertext; decryption should return ⊥ (rejected)
4. **IND-CCA Game** — run the CCA distinguishing game; advantage ≈ 0
5. **Comparison** — side-by-side showing CPA (malleable) vs CCA (tamper-proof)

✅ **Verify:** Tampered ciphertexts are always rejected. CCA game advantage ≈ 0.

---

### PA#7 — Merkle-Damgård

**Tab:** `PA#7 — MD`

1. **Hash a message** — enter text and see the MD construction process
2. **Chain visualization** — watch the compression function iterate: H₀ → H₁ → ... → Hₙ
3. **Padding** — see the length-encoded padding applied
4. **Determinism** — same input always produces same hash

✅ **Verify:** Hash is deterministic. Chain visualization shows block-by-block processing.

---

### PA#8 — Collision-Resistant Hash (DLP-based)

**Tab:** `PA#8 — CRHF`

1. **DLP Hash** — hash a message using the discrete-log based hash
2. **Collision search** — click to attempt birthday-attack collision search
3. **Parameters** — shows the group (p, g, h) parameters
4. **Hash comparison** — hash two different messages and compare outputs

✅ **Verify:** Different messages produce different hashes (with overwhelming probability). Collision search demonstrates difficulty.

---

### PA#9 — Birthday Attack

**Tab:** `PA#9 — Birthday`

1. **Run Birthday Attack** — specify hash output size and number of samples
2. **Collision detection** — watch as samples are generated and compared
3. **Statistics** — see the expected vs actual collision probability
4. **Graph** — birthday probability curve visualization

✅ **Verify:** Collisions appear around √(2^n) samples as predicted by the birthday paradox.

---

### PA#10 — HMAC

**Tab:** `PA#10 — HMAC`

1. **Generate HMAC key** — click to generate
2. **Compute HMAC** — enter message, see HMAC(k, m) = H((k⊕opad) || H((k⊕ipad) || m))
3. **Verify** — verify HMAC tag
4. **Tamper test** — modify message; HMAC verification fails
5. **Length extension** — demonstrate why HMAC is needed over plain H(k || m)

✅ **Verify:** HMAC is deterministic for same (key, message). Tampering always detected.

---

### PA#11 — Diffie-Hellman

**Tab:** `PA#11 — DH`

1. **Generate DH parameters** — safe prime p, generator g, order q
2. **Key Exchange** — Alice generates (a, gᵃ), Bob generates (b, gᵇ), shared secret = gᵃᵇ
3. **Shared secret match** — verify both sides compute the same shared secret
4. **DDH Test** — run distinguishing test to verify DDH hardness

✅ **Verify:** Alice's and Bob's shared secrets match. DDH distinguishing advantage ≈ 0.

---

### PA#12 — RSA

**Tab:** `PA#12 — RSA`

1. **Generate RSA keys** — generates (N, e, d) using your own Miller-Rabin primes
2. **Encrypt/Decrypt** — enter a message m, encrypt as mᵉ mod N, decrypt as cᵈ mod N
3. **Correctness** — verify Dec(Enc(m)) = m
4. **CPA Game** — textbook RSA is deterministic (not CPA-secure) — demonstrate this
5. **Batch test** — run multiple encrypt/decrypt cycles

✅ **Verify:** Decryption always recovers plaintext. RSA determinism is demonstrated.

---

### PA#13 — Primality (Miller-Rabin)

**Tab:** `PA#13 — Primes`

1. **Generate prime** — generate a prime of specified bit-length using Miller-Rabin
2. **Test primality** — enter a number and test if it's prime
3. **Witness visualization** — see the Miller-Rabin witnesses tested
4. **Safe prime generation** — generate safe primes p where (p-1)/2 is also prime
5. **Batch test** — test multiple primes for correctness

✅ **Verify:** Generated primes pass Miller-Rabin. Known composites are rejected. Safe primes have prime (p-1)/2.

---

### PA#14 — CRT (Chinese Remainder Theorem)

**Tab:** `PA#14 — CRT`

1. **CRT Solver** — enter a system of congruences and solve using CRT
2. **RSA-CRT** — demonstrate RSA decryption speedup using CRT
3. **Visualization** — see the CRT reconstruction step-by-step
4. **Speed comparison** — compare RSA decrypt time with and without CRT

✅ **Verify:** CRT solution satisfies all congruences. RSA-CRT produces same result as standard RSA.

---

### PA#15 — Digital Signatures (Hash-then-Sign)

**Tab:** `PA#15 — Sigs`

**Sub-tabs:** Sign & Verify | Forgery | EUF-CMA

1. **Sign & Verify:**
   - Click **"Generate Signing Keys (128-bit RSA)"**
   - Enter a message (default: "Hello World"), click **"Sign"**
   - Click **"Verify"** — should show ✅ VALID with H(m) matching σᵉ mod N
   - Click **"Tamper"** — modified message should show ❌ REJECTED

2. **Forgery:**
   - Click **"Run Multiplicative Forgery"**
   - Left side: Raw RSA — forgery succeeds (σ₁·σ₂ valid on m₁·m₂)
   - Right side: Hash-then-Sign — forgery defeated (H(m₁·m₂) ≠ H(m₁)·H(m₂))

3. **EUF-CMA:**
   - Click **"Run EUF-CMA Game"**
   - 20 oracle queries, 5 forgery attempts — all should be rejected

✅ **Verify:** Valid signatures verify. Tampered messages rejected. Multiplicative forgery blocked by hash. EUF-CMA forgeries all fail.

---

### PA#16 — ElGamal PKC

**Tab:** `PA#16 — ElGamal`

**Sub-tabs:** Encrypt/Decrypt | Malleability | IND-CPA

1. **Encrypt/Decrypt:**
   - Click **"Generate ElGamal Keys"**
   - Enter plaintext m (e.g., 42), click **"Encrypt"**
   - Click **"Decrypt"** — should recover m = 42

2. **Malleability:**
   - Click **"Multiply c₂ by 2"** — shows Dec(c₁, 2·c₂) = 2m = 84
   - Click **"Batch Test (20)"** — verify 100% success rate

3. **IND-CPA:**
   - Click **"Run IND-CPA Game"** — adversary advantage ≈ 0

✅ **Verify:** Decryption recovers plaintext. Malleability: multiplying c₂ by k scales plaintext by k. IND-CPA advantage ≈ 0.

---

### PA#17 — CCA-Secure PKC (Encrypt-then-Sign)

**Tab:** `PA#17 — CCA`

**Sub-tabs:** CCA Contrast | CCA2 Game | Lineage

1. **CCA Contrast:**
   - Click **"Generate CCA Key Bundle"**
   - Click **"Run Tamper Comparison"**
   - Left: ElGamal CCA exploit succeeds (tampered ciphertext decrypts to 2m)
   - Right: Encrypt-then-Sign rejects tampered ciphertext (⊥)

2. **CCA2 Game:**
   - Click **"Run CCA2 Game (10 trials)"**
   - All 10 modified ciphertexts should be **Rejected: 10/10**

3. **Lineage:**
   - View the full dependency chain

✅ **Verify:** Plain ElGamal is malleable. Encrypt-then-Sign blocks malleability. CCA2 game: 10/10 rejected.

---

### PA#18 — Oblivious Transfer

**Tab:** `PA#18 — OT`

**Sub-tabs:** Play OT | Privacy | Correctness

1. **Play OT:**
   - Alice's messages are hidden (████)
   - Click **"Choose 0"** — reveals m₀, m₁ stays "??"
   - Click **"Choose 1"** — reveals m₁, m₀ stays "??"
   - Click **"Cheat Attempt"** — brute force fails (cannot decrypt C_{1-b})

2. **Privacy:**
   - Click **"Receiver Privacy (50 trials)"** — sender's guessing advantage ≈ 0
   - Click **"Sender Privacy"** — brute force search fails

3. **Correctness:**
   - Click **"Run 100-Trial Test"** — should show **100/100 Passed**

✅ **Verify:** Only chosen message is revealed. Cheat attempt fails. 100/100 correctness trials pass.

---

### PA#19 — Secure AND Gate

**Tab:** `PA#19 — AND`

**Sub-tabs:** AND/XOR/NOT | Truth Table

1. **AND/XOR/NOT:**
   - Set Alice's bit (0 or 1) and Bob's bit (0 or 1)
   - Click **"Compute AND"** — shows step-by-step OT protocol
   - Click **"Compute XOR"** — shows additive secret sharing (no OT)
   - Click **"NOT(a)"** — shows local bit flip
   - Click **"Run all 4"** — runs all 4 input combinations, shows truth table

2. **Truth Table:**
   - Click **"Run Truth Table Test"** — runs 10 trials × 4 combos for AND and XOR
   - All should pass (40 AND + 40 XOR = 80/80)

✅ **Verify:** AND truth table correct (0∧0=0, 0∧1=0, 1∧0=0, 1∧1=1). XOR truth table correct. All trials pass.

---

### PA#20 — Secure 2-Party MPC

**Tab:** `PA#20 — MPC`

**Sub-tabs:** Millionaire's | Equality | Addition | Lineage

1. **Millionaire's Problem:**
   - Set Alice's wealth slider (e.g., 7) and Bob's wealth slider (e.g., 12)
   - Select **4-bit (0–15)** for fast computation
   - Click **"Who is richer?"** — should say **"Bob is richer!"**
   - Click **"Circuit Trace"** to expand gate-by-gate log
   - Swap values (Alice=12, Bob=7) → **"Alice is richer!"**

2. **Equality Test:**
   - Set both to 9
   - Click **"Are they equal?"** — should say **"Values are EQUAL"**
   - Set different values → **"Values are NOT equal"**

3. **Addition:**
   - Set Alice=5, Bob=3
   - Click **"Compute sum"** — should say **"Sum = 8 (mod 16)"**

4. **Lineage:**
   - View the full call-stack trace from PA#20 → PA#19 → PA#18 → PA#16 → PA#11 → PA#13

✅ **Verify:** Millionaire's gives correct comparison. Equality works. Addition: (5+3) mod 16 = 8. All match plain eval.

---

## Quick Verification Checklist

| PA | Tab | Quick Test | Expected Result |
|----|-----|-----------|-----------------|
| 0 | Clique Explorer | Switch foundations | All outputs change |
| 1 | OWF & PRG | Generate key, evaluate OWF | Deterministic output |
| 2 | GGM PRF | Evaluate F_k(x) twice | Same output both times |
| 3 | CPA Enc | Encrypt same msg twice | Different ciphertexts |
| 4 | Modes | Encrypt repeating blocks in ECB vs CBC | ECB shows patterns |
| 5 | MACs | Tag → Verify → Tamper → Verify | ✅ then ❌ |
| 6 | CCA | Tamper ciphertext → Decrypt | Returns ⊥ |
| 7 | MD | Hash same message twice | Same hash |
| 8 | CRHF | Hash two messages | Different hashes |
| 9 | Birthday | Run attack with small hash | Collision found |
| 10 | HMAC | Tag → Verify → Tamper | ✅ then ❌ |
| 11 | DH | Key exchange | Shared secrets match |
| 12 | RSA | Enc → Dec | Recovers plaintext |
| 13 | Primes | Generate + test | Miller-Rabin passes |
| 14 | CRT | Solve system | Solution satisfies all |
| 15 | Sigs | Sign → Verify → Tamper | ✅ then ❌ |
| 16 | ElGamal | Enc(42) → Dec | Recovers 42 |
| 17 | CCA PKC | Tamper comparison | EtS rejects, ElGamal doesn't |
| 18 | OT | Choose 0 or 1 | Only chosen msg revealed |
| 19 | AND | Compute AND(1,1) | Result = 1 |
| 20 | MPC | Alice=7, Bob=12 | "Bob is richer!" |

---

## Dependency Chain

```
PA#1  (OWF/PRG)     ← AES or DLP foundation
PA#2  (GGM PRF)     ← PA#1 PRG
PA#3  (CPA Enc)     ← PA#2 PRF
PA#4  (Modes)       ← AES (PRP)
PA#5  (MACs)        ← PA#2 PRF
PA#6  (CCA Enc)     ← PA#3 + PA#5 (Encrypt-then-MAC)
PA#7  (MD)          ← PA#2 PRF (compression function)
PA#8  (CRHF)        ← DLP-based hash
PA#9  (Birthday)    ← PA#8 CRHF
PA#10 (HMAC)        ← PA#7 MD + PA#5 MAC
PA#11 (DH)          ← PA#13 (safe prime generation)
PA#12 (RSA)         ← PA#13 (prime generation)
PA#13 (Primes)      ← Miller-Rabin (standalone)
PA#14 (CRT)         ← PA#12 RSA
PA#15 (Sigs)        ← PA#12 RSA + PA#8 CRHF
PA#16 (ElGamal)     ← PA#11 DH
PA#17 (CCA PKC)     ← PA#15 Sigs + PA#16 ElGamal
PA#18 (OT)          ← PA#16 ElGamal
PA#19 (AND Gate)    ← PA#18 OT
PA#20 (MPC)         ← PA#19 AND/XOR/NOT
```

---

## Troubleshooting

| Issue | Solution |
|-------|---------|
| `npm run dev` fails | Run `npm install` first |
| Page is blank | Check browser console (F12) for errors |
| Slow PA#18/19/20 | These use ElGamal OT — each AND gate is a full PKC operation. Use 4-bit mode for PA#20 |
| Port 5173 in use | Kill the existing process or Vite will auto-select another port |
