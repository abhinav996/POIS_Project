import { useState } from 'react';
import {
  ccaPkcKeygen, ccaEncrypt, ccaDecrypt,
  cca2Game, ccaContrastDemo, getLineage,
} from '../crypto/ccaPkc.js';
import { elgamalEnc, elgamalDec } from '../crypto/elgamal.js';

/**
 * CcaPkcPanel — PA#17 Interactive Demo
 * "CCA Malleability Blocked" — two-step tamper flow with lineage
 */
export default function CcaPkcPanel() {
  const [subTab, setSubTab] = useState('contrast'); // contrast | cca2 | lineage
  const [keyBundle, setKeyBundle] = useState(null);
  const [isRunning, setIsRunning] = useState(false);
  const [message, setMessage] = useState('42');

  // Two-step tamper flow
  const [encResult, setEncResult] = useState(null);
  const [tamperResult, setTamperResult] = useState(null);
  const [oracleResult, setOracleResult] = useState(null);
  const [elgamalContrast, setElgamalContrast] = useState(null);

  const [cca2Result, setCca2Result] = useState(null);

  const generateKeys = () => {
    setIsRunning(true);
    setTimeout(() => {
      setKeyBundle(ccaPkcKeygen(128));
      setEncResult(null); setTamperResult(null); setOracleResult(null); setElgamalContrast(null);
      setCca2Result(null);
      setIsRunning(false);
    }, 50);
  };

  // Step 1: Encrypt message using Encrypt-then-Sign
  const runEncrypt = () => {
    if (!keyBundle) return;
    const m = BigInt(message);
    const result = ccaEncrypt(keyBundle.enc.pk, keyBundle.sig.sk, m);
    setEncResult({ ...result, m: m.toString() });
    setTamperResult(null); setOracleResult(null); setElgamalContrast(null);
  };

  // Step 2: Tamper with ciphertext
  const runTamper = () => {
    if (!encResult) return;
    const c2Tampered = (encResult.c2 * 2n) % keyBundle.enc.pk.p;
    setTamperResult({
      c2_original: encResult.c2.toString(16),
      c2_tampered: c2Tampered.toString(16),
      c1: encResult.c1,
      c2: c2Tampered,
      sigma: encResult.sigma,
    });
    setOracleResult(null);
    setElgamalContrast(null);
  };

  // Step 3: Submit to decryption oracle
  const runOracle = () => {
    if (!tamperResult || !keyBundle) return;
    // CCA-secure: verify first, should reject
    const ccaDec = ccaDecrypt(keyBundle.enc.sk, keyBundle.sig.vk, tamperResult.c1, tamperResult.c2, tamperResult.sigma);
    // Contrast: plain ElGamal (no signature) — tampered goes through
    const plainDec = elgamalDec(keyBundle.enc.sk, tamperResult.c1, tamperResult.c2);
    const expected2m = (BigInt(encResult.m) * 2n) % keyBundle.enc.pk.p;

    setOracleResult({
      ccaRejected: ccaDec.rejected,
      ccaReason: ccaDec.reason,
      ccaResult: ccaDec.m?.toString() || '⊥',
      plainResult: plainDec.toString(),
      expected2m: expected2m.toString(),
      plainExploitWorks: plainDec === expected2m,
    });
  };

  const runCca2 = () => {
    if (!keyBundle) return;
    setIsRunning(true);
    setTimeout(() => {
      setCca2Result(cca2Game(keyBundle, 10));
      setIsRunning(false);
    }, 50);
  };

  const lineage = getLineage();

  const fmt = (v) => {
    if (!v) return '';
    const s = typeof v === 'bigint' ? v.toString(16) : String(v);
    return s.length > 20 ? s.slice(0, 10) + '...' + s.slice(-8) : s;
  };

  return (
    <section className="demo-panel" id="ccapkc-panel">
      <div className="demo-panel__header" style={{ borderLeft: '3px solid #e84393' }}>
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa" style={{ background: '#e84393' }}>PA#17</span>
          CCA-Secure PKC (Encrypt-then-Sign)
        </h2>
      </div>
      <div className="demo-panel__body">
        <div className="mode-tabs">
          <button className={`mode-tab ${subTab === 'contrast' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('contrast')}>🔒 CCA Demo</button>
          <button className={`mode-tab ${subTab === 'cca2' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('cca2')}>🎮 CCA2 Game</button>
          <button className={`mode-tab ${subTab === 'lineage' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('lineage')}>🌳 Lineage</button>
        </div>

        {/* CCA Demo: step-by-step */}
        {subTab === 'contrast' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">CCA Malleability Blocked</h3>

            <button className="demo-btn" onClick={generateKeys} disabled={isRunning}>
              {isRunning ? '⏳...' : '🔑 Generate CCA Key Bundle'}
            </button>

            {keyBundle && (
              <>
                {/* Step 1: Encrypt */}
                <div className="control-group" style={{ marginTop: '0.3rem' }}>
                  <label className="control-label">Message m (integer):</label>
                  <input className="control-input" value={message} onChange={e => setMessage(e.target.value)} />
                </div>
                <div className="demo-controls-row">
                  <button className="demo-btn" onClick={runEncrypt}>🔐 Encrypt-then-Sign</button>
                  <button className="demo-btn demo-btn--secondary" onClick={runTamper} disabled={!encResult}>
                    🔨 Tamper with C_E
                  </button>
                  <button className="demo-btn demo-btn--secondary" onClick={runOracle} disabled={!tamperResult}>
                    🔓 Decryption Oracle
                  </button>
                </div>

                {/* Show ciphertext + signature */}
                {encResult && (
                  <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
                    <div className="test-result__header">
                      <span className="test-result__status">Ciphertext (C_E, σ)</span>
                    </div>
                    <div className="test-result__detail">
                      <div>m = {encResult.m}</div>
                      <div>c₁ = <code>{fmt(encResult.c1.toString(16))}</code></div>
                      <div>c₂ = <code>{fmt(encResult.c2.toString(16))}</code></div>
                      <div>σ (signature) = <code>{fmt(encResult.sigma.toString(16))}</code></div>
                      {!tamperResult && (
                        <div style={{ color: 'var(--gold)', fontWeight: 600, marginTop: '0.2rem' }}>
                          👆 Now click "Tamper with C_E" to simulate CCA attacker...
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* Tamper result */}
                {tamperResult && (
                  <div className="test-result test-result--fail" style={{ marginTop: '0.3rem' }}>
                    <div className="test-result__header">
                      <span className="test-result__status test-result__status--fail">⚠️ Tampered Ciphertext</span>
                    </div>
                    <div className="test-result__detail">
                      <div>c₂ (original): <code>{fmt(tamperResult.c2_original)}</code></div>
                      <div>c₂ (tampered = 2·c₂): <code>{fmt(tamperResult.c2_tampered)}</code></div>
                      <div>σ (unchanged): <code>{fmt(tamperResult.sigma.toString(16))}</code></div>
                      {!oracleResult && (
                        <div style={{ color: 'var(--gold)', fontWeight: 600, marginTop: '0.2rem' }}>
                          👆 Click "Decryption Oracle" to submit tampered ciphertext...
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* Decryption Oracle Result — side-by-side */}
                {oracleResult && (
                  <div className="mall-comparison" style={{ marginTop: '0.5rem' }}>
                    {/* Right: Encrypt-then-Sign */}
                    <div className="mall-side mall-side--secure">
                      <h4 className="mall-side__title">✅ Encrypt-then-Sign (PA#17)</h4>
                      <div className="mall-side__detail">
                        <div>1. Verify σ against tampered C_E...</div>
                        <div style={{ fontWeight: 700, color: 'var(--green)' }}>
                          → Signature invalid, decryption aborted, output ⊥
                        </div>
                        <div>Result: <strong>{oracleResult.ccaResult}</strong></div>
                        <div className="mall-side__verdict mall-side__verdict--pass">
                          {oracleResult.ccaReason}
                        </div>
                      </div>
                    </div>

                    {/* Left: Plain ElGamal */}
                    <div className="mall-side mall-side--malleable">
                      <h4 className="mall-side__title">❌ Plain ElGamal (PA#16)</h4>
                      <div className="mall-side__detail">
                        <div>Dec(tampered): <strong>{oracleResult.plainResult}</strong></div>
                        <div>Expected 2m = {oracleResult.expected2m}</div>
                        <div className={`mall-side__verdict ${oracleResult.plainExploitWorks ? 'mall-side__verdict--fail' : 'mall-side__verdict--pass'}`}>
                          {oracleResult.plainExploitWorks
                            ? '⚠️ CCA exploit: tampered ciphertext decrypts to 2m!'
                            : 'Unexpected result.'}
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {/* CCA2 Game */}
        {subTab === 'cca2' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">IND-CCA2 Game</h3>
            <p className="demo-comparison__note">
              Adversary has both encryption and decryption oracles. Modified ciphertexts should be rejected.
            </p>
            {!keyBundle && <p className="demo-comparison__note">⚠️ Generate keys first in CCA Demo tab.</p>}
            {keyBundle && (
              <>
                <button className="demo-btn" onClick={runCca2} disabled={isRunning}>
                  {isRunning ? '⏳...' : '🎮 Run CCA2 Game (10 trials)'}
                </button>

                {cca2Result && (
                  <div style={{ marginTop: '0.5rem' }}>
                    <div className={`test-result ${cca2Result.accepted === 0 ? 'test-result--pass' : 'test-result--fail'}`}>
                      <div className="test-result__header">
                        <span className="test-result__status">CCA2 Result</span>
                        <span className="test-result__pvalue">Rejected: {cca2Result.rejected}/{cca2Result.trials}</span>
                      </div>
                      <div className="test-result__detail">
                        {cca2Result.results.map((r, i) => (
                          <div key={i} style={{ fontSize: '0.65rem' }}>
                            Trial {r.trial}: m={r.originalM.slice(0, 10)}... → {r.rejected ? '⊥ Rejected' : '⚠️ Accepted'}
                          </div>
                        ))}
                        <div style={{ marginTop: '0.2rem', fontWeight: 600 }}>{cca2Result.note}</div>
                      </div>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {/* Lineage — detailed with method calls like PA#20 */}
        {subTab === 'lineage' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Full Dependency Chain (Task 5)</h3>
            <p className="demo-comparison__note">
              No library substitutions at any layer. All cryptographic primitives are hand-implemented.
            </p>
            <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
              <div className="test-result__detail">
                <pre style={{ fontFamily: 'var(--font-mono)', fontSize: '0.65rem', lineHeight: '1.5', margin: 0, whiteSpace: 'pre-wrap' }}>
{`PA#17 ccaEncrypt(pkEnc, skSign, m)
  ├── PA#16 elgamalEnc(pk, m)          → (c₁, c₂)
  │     └── PA#11 modPow(g, r, p)      → DH group op
  │           └── PA#13 isPrime(p)     → safe prime verified
  ├── PA#15 sign(sk, ciphertextStr)    → σ
  │     ├── PA#8  dlpHash(m)           → H(m) via DLP compression
  │     │     └── PA#7 merkleDamgard() → Merkle-Damgård iteration
  │     └── PA#12 modPowBig(H(m), d, N) → σ = H(m)^d mod N
  │           └── PA#13 millerRabin()  → RSA prime generation

PA#17 ccaDecrypt(skEnc, vkSign, c₁, c₂, σ)
  ├── PA#15 verify(vk, ciphertextStr, σ)
  │     ├── PA#12 modPowBig(σ, e, N)   → σ^e mod N
  │     └── PA#8  dlpHash(ciphertextStr) → H(m)
  │           └── PA#7 merkleDamgard()
  ├── IF INVALID → return ⊥ (never decrypt)
  └── PA#16 elgamalDec(sk, c₁, c₂)    → m
        └── PA#11 modPow(c₁, x, p)    → shared secret`}
                </pre>
                <div style={{ marginTop: '0.4rem', fontStyle: 'italic', fontSize: '0.65rem' }}>
                  {lineage.note}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
