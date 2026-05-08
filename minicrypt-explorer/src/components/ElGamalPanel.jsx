import { useState } from 'react';
import {
  elgamalKeygen, Enc, Dec,
  msgToGroupElement, groupElementToMsg,
  malleabilityAttack, malleabilityBatch, cpaGame,
  tinyGroupCpaGame, ccaFailDemo,
} from '../crypto/elgamal.js';

/**
 * ElGamalPanel — PA#16 Interactive Demo
 * "ElGamal Malleability" demo with CPA/CCA side panel, tiny-group distinguisher.
 */
export default function ElGamalPanel() {
  const [subTab, setSubTab] = useState('encrypt'); // encrypt | malleability | cpa | cca
  const [keys, setKeys] = useState(null);
  const [isRunning, setIsRunning] = useState(false);
  const [mInput, setMInput] = useState('42');
  const [encResult, setEncResult] = useState(null);
  const [decResult, setDecResult] = useState(null);
  // Malleability
  const [mallEncResult, setMallEncResult] = useState(null);
  const [mallDecResult, setMallDecResult] = useState(null);
  const [batchResult, setBatchResult] = useState(null);
  // CPA
  const [cpaResult, setCpaResult] = useState(null);
  const [tinyCpaResult, setTinyCpaResult] = useState(null);
  // CCA
  const [ccaResult, setCcaResult] = useState(null);

  const generateKeys = () => {
    const k = elgamalKeygen();
    setKeys(k);
    setEncResult(null); setDecResult(null); setMallEncResult(null); setMallDecResult(null);
  };

  const runEncrypt = () => {
    if (!keys) return;
    const m = BigInt(mInput);
    const result = Enc(keys.pk, m);
    setEncResult({ ...result, m: m.toString() });
    setDecResult(null);
  };

  const runDecrypt = () => {
    if (!keys || !encResult) return;
    const m = Dec(keys.sk, encResult.c1, encResult.c2);
    setDecResult({ m: m.toString(), original: encResult.m, match: m.toString() === encResult.m });
  };

  // Malleability: Step 1 - encrypt and show modified ciphertext (NO decryption yet)
  const runMallEncrypt = () => {
    if (!keys) return;
    const m = BigInt(mInput);
    const { c1, c2, r } = Enc(keys.pk, m);
    const c2Modified = (c2 * 2n) % keys.pk.p;
    setMallEncResult({
      m: m.toString(), c1, c2, c2Modified, r,
      c1Hex: c1.toString(16), c2Hex: c2.toString(16), c2ModHex: c2Modified.toString(16),
    });
    setMallDecResult(null); // Reset decryption
  };

  // Malleability: Step 2 - decrypt both (requires clicking "Decrypt")
  const runMallDecrypt = () => {
    if (!keys || !mallEncResult) return;
    const decOriginal = Dec(keys.sk, mallEncResult.c1, mallEncResult.c2);
    const decModified = Dec(keys.sk, mallEncResult.c1, mallEncResult.c2Modified);
    const expected = (BigInt(mallEncResult.m) * 2n) % keys.pk.p;
    setMallDecResult({
      decOriginal: decOriginal.toString(),
      decModified: decModified.toString(),
      expected: expected.toString(),
      success: decModified === expected,
    });
  };

  const runBatch = () => {
    if (!keys) return;
    setIsRunning(true);
    setTimeout(() => {
      setBatchResult(malleabilityBatch(keys.pk, keys.sk, 100));
      setIsRunning(false);
    }, 50);
  };

  const runCpa = () => {
    if (!keys) return;
    setIsRunning(true);
    setTimeout(() => {
      setCpaResult(cpaGame(keys.pk, 200));
      setIsRunning(false);
    }, 50);
  };

  const runTinyCpa = () => {
    setIsRunning(true);
    setTimeout(() => {
      setTinyCpaResult(tinyGroupCpaGame(100));
      setIsRunning(false);
    }, 50);
  };

  const runCcaFail = () => {
    if (!keys) return;
    setCcaResult(ccaFailDemo(keys.pk, keys.sk, BigInt(mInput)));
  };

  const fmt = (v) => {
    if (!v) return '';
    return v.length > 20 ? v.slice(0, 10) + '...' + v.slice(-8) : v;
  };

  return (
    <section className="demo-panel" id="elgamal-panel">
      <div className="demo-panel__header" style={{ borderLeft: '3px solid #fdcb6e' }}>
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa" style={{ background: '#fdcb6e', color: '#2d3436' }}>PA#16</span>
          ElGamal Public-Key Cryptosystem
        </h2>
      </div>
      <div className="demo-panel__body">
        <div className="mode-tabs">
          <button className={`mode-tab ${subTab === 'encrypt' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('encrypt')}>🔐 Enc/Dec</button>
          <button className={`mode-tab ${subTab === 'malleability' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('malleability')}>🔓 Malleability</button>
          <button className={`mode-tab ${subTab === 'cpa' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('cpa')}>🎯 CPA Game</button>
          <button className={`mode-tab ${subTab === 'cca' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('cca')}>⚔️ CCA Failure</button>
        </div>

        {/* Encrypt/Decrypt */}
        {subTab === 'encrypt' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Enc(pk, m) &amp; Dec(sk, c₁, c₂)</h3>
            <button className="demo-btn" onClick={generateKeys}>🔑 Generate ElGamal Keys</button>

            {keys && (
              <>
                <div className="demo-step-mini" style={{ marginTop: '0.3rem' }}>
                  <span className="demo-step-mini__label">pk: h = g<sup>x</sup></span>
                  <code className="demo-step-mini__hex">{keys.pk.h.toString(16)}</code>
                </div>
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">sk: x</span>
                  <code className="demo-step-mini__hex">{keys.sk.toString(16)}</code>
                </div>

                <div className="control-group" style={{ marginTop: '0.3rem' }}>
                  <label className="control-label">Plaintext m (integer, group element):</label>
                  <input className="control-input" value={mInput} onChange={e => setMInput(e.target.value)} />
                </div>

                <div className="demo-controls-row">
                  <button className="demo-btn" onClick={runEncrypt}>🔐 Enc(pk, m)</button>
                  <button className="demo-btn demo-btn--secondary" onClick={runDecrypt} disabled={!encResult}>🔓 Dec(sk, c₁, c₂)</button>
                </div>

                {encResult && (
                  <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
                    <div className="test-result__header">
                      <span className="test-result__status">Ciphertext</span>
                    </div>
                    <div className="test-result__detail">
                      <div>c₁ = g<sup>r</sup>: <code>{encResult.c1.toString(16)}</code></div>
                      <div>c₂ = m·h<sup>r</sup>: <code>{encResult.c2.toString(16)}</code></div>
                      <div>r (random nonce): <code>{encResult.r.toString(16)}</code></div>
                    </div>
                  </div>
                )}

                {decResult && (
                  <div className={`test-result ${decResult.match ? 'test-result--pass' : 'test-result--fail'}`} style={{ marginTop: '0.3rem' }}>
                    <div className="test-result__header">
                      <span className="test-result__status">Dec(sk, c₁, c₂)</span>
                      <span className="test-result__pvalue">{decResult.match ? '✅ Correct' : '❌ Mismatch'}</span>
                    </div>
                    <div className="test-result__detail">
                      <div>m = c₂ · (c₁<sup>x</sup>)<sup>-1</sup> = <code>{decResult.m}</code></div>
                      <div>Original m = <code>{decResult.original}</code></div>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {/* Malleability */}
        {subTab === 'malleability' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">ElGamal Malleability Attack</h3>
            <p className="demo-comparison__note">
              Given (c₁, c₂) for unknown m, construct (c₁, 2·c₂ mod p).
              Click "Encrypt" first, then "Decrypt" to reveal the exploit.
            </p>
            {!keys && <p className="demo-comparison__note">⚠️ Generate keys first in Enc/Dec tab.</p>}
            {keys && (
              <>
                <div className="control-group">
                  <label className="control-label">Plaintext m:</label>
                  <input className="control-input" value={mInput} onChange={e => setMInput(e.target.value)} />
                </div>
                <div className="demo-controls-row">
                  <button className="demo-btn" onClick={runMallEncrypt}>🔐 Encrypt &amp; Modify c₂</button>
                  <button className="demo-btn demo-btn--secondary" onClick={runMallDecrypt} disabled={!mallEncResult}>
                    🔓 Click Decrypt
                  </button>
                  <button className="demo-btn demo-btn--secondary" onClick={runBatch} disabled={isRunning}>
                    📊 Success Counter (100)
                  </button>
                </div>

                {mallEncResult && (
                  <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
                    <div className="test-result__header">
                      <span className="test-result__status">Ciphertext (Original &amp; Modified)</span>
                    </div>
                    <div className="test-result__detail">
                      <div>Original m: {mallEncResult.m}</div>
                      <div>c₂ (original): <code>{fmt(mallEncResult.c2Hex)}</code></div>
                      <div>c₂ (modified = 2·c₂): <code>{fmt(mallEncResult.c2ModHex)}</code></div>
                      {!mallDecResult && (
                        <div style={{ marginTop: '0.3rem', color: 'var(--gold)', fontWeight: 600 }}>
                          👆 Now click "Click Decrypt" to reveal the exploit...
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {mallDecResult && (
                  <div style={{ marginTop: '0.3rem' }}>
                    <div className="test-result test-result--fail">
                      <div className="test-result__header">
                        <span className="test-result__status test-result__status--fail">⚠️ Malleability Exploit</span>
                      </div>
                      <div className="test-result__detail">
                        <div>Dec(c₁, c₂) = {mallDecResult.decOriginal}</div>
                        <div>Dec(c₁, 2·c₂) = <strong>{mallDecResult.decModified}</strong></div>
                        <div>Expected (2·m) = {mallDecResult.expected}</div>
                      </div>
                    </div>
                    <div className={`dh-match ${mallDecResult.success ? 'dh-match--no' : 'dh-match--yes'}`}>
                      {mallDecResult.success
                        ? '⚠️ Malleability confirmed: Dec(c₁, 2·c₂) = 2·m — without knowing m or sk!'
                        : '❌ Unexpected failure.'}
                    </div>
                  </div>
                )}

                {batchResult && (
                  <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
                    <div className="test-result__header">
                      <span className="test-result__status">📊 Success Counter</span>
                      <span className="test-result__pvalue">{batchResult.rate}</span>
                    </div>
                    <div className="test-result__detail">
                      Malleability attack succeeds {batchResult.successes}/{batchResult.trials} times (should be 100%).
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {/* CPA Game Side Panel */}
        {subTab === 'cpa' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">IND-CPA Game — Large Group vs Tiny Group</h3>
            <p className="demo-comparison__note">
              Under DDH in a large group, adversary advantage ≈ 0 (CPA-secure).
              In a tiny group (q ≈ 2<sup>10</sup>), DLP is easy → distinguisher succeeds.
            </p>
            {!keys && <p className="demo-comparison__note">⚠️ Generate keys first in Enc/Dec tab (for large group test).</p>}

            <div className="demo-controls-row">
              {keys && (
                <button className="demo-btn" onClick={runCpa} disabled={isRunning}>
                  {isRunning ? '⏳...' : '🎯 Large Group CPA (200 trials)'}
                </button>
              )}
              <button className="demo-btn demo-btn--secondary" onClick={runTinyCpa} disabled={isRunning}>
                {isRunning ? '⏳...' : '🧪 Tiny Group (q≈2¹⁰) CPA (100 trials)'}
              </button>
            </div>

            {(cpaResult || tinyCpaResult) && (
              <div className="mall-comparison" style={{ marginTop: '0.5rem' }}>
                {cpaResult && (
                  <div className="mall-side mall-side--secure">
                    <h4 className="mall-side__title">✅ Large Group (q ≈ 2³¹)</h4>
                    <div className="mall-side__detail">
                      <div>Trials: {cpaResult.trials}</div>
                      <div>Correct: {cpaResult.correct}</div>
                      <div>Advantage: <strong>{cpaResult.advantage}</strong></div>
                      <div className="mall-side__verdict mall-side__verdict--pass">
                        DDH-hard → CPA-secure (advantage ≈ 0)
                      </div>
                    </div>
                  </div>
                )}
                {tinyCpaResult && (
                  <div className="mall-side mall-side--malleable">
                    <h4 className="mall-side__title">❌ Tiny Group (q ≈ 2¹⁰)</h4>
                    <div className="mall-side__detail">
                      <div>p = {tinyCpaResult.tinyP}, q = {tinyCpaResult.tinyQ}</div>
                      <div>Recovered x (DLP): {tinyCpaResult.recoveredX}</div>
                      <div>Trials: {tinyCpaResult.trials}</div>
                      <div>Correct: {tinyCpaResult.correct}</div>
                      <div>Advantage: <strong>{tinyCpaResult.advantage}</strong></div>
                      <div className="mall-side__verdict mall-side__verdict--fail">
                        DDH-easy → Distinguisher succeeds (advantage ≈ 0.5)
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* CCA Failure Side Panel */}
        {subTab === 'cca' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">CCA Failure — Decryption Oracle Attack</h3>
            <div style={{ background: 'rgba(255,255,255,0.04)', padding: '0.5rem', borderRadius: '6px', marginBottom: '0.5rem', fontSize: '0.72rem', lineHeight: 1.5 }}>
              <strong>🚨 Attack:</strong> ElGamal is CPA-secure but NOT CCA-secure.
              An attacker with access to a decryption oracle can submit a <em>modified</em> ciphertext
              (c₁, 2·c₂) and receive 2m back. Dividing by 2 recovers the original plaintext m.
            </div>
            {!keys && <p className="demo-comparison__note">⚠️ Generate keys first in Enc/Dec tab.</p>}
            {keys && (
              <>
                <div className="control-group">
                  <label className="control-label">Plaintext m:</label>
                  <input className="control-input" value={mInput} onChange={e => setMInput(e.target.value)} />
                </div>
                <button className="demo-btn" onClick={runCcaFail}>⚔️ Run CCA Attack</button>

                {ccaResult && (
                  <div style={{ marginTop: '0.5rem' }}>
                    <div className="test-result test-result--fail">
                      <div className="test-result__header">
                        <span className="test-result__status test-result__status--fail">CCA Attack Result</span>
                      </div>
                      <div className="test-result__detail">
                        <div>Original m: <code>{ccaResult.originalM}</code></div>
                        <div>c₂ (original): <code>{fmt(ccaResult.c2_original)}</code></div>
                        <div>c₂ (modified = 2·c₂): <code>{fmt(ccaResult.c2_modified)}</code></div>
                        <div>Oracle response (Dec of modified): <code>{ccaResult.oracleResponse}</code></div>
                        <div>Recovered m (oracle / 2): <strong>{ccaResult.recoveredM}</strong></div>
                      </div>
                    </div>
                    <div className={`dh-match ${ccaResult.success ? 'dh-match--no' : 'dh-match--yes'}`}>
                      {ccaResult.note}
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
