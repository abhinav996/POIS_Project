import { useState } from 'react';
import {
  elgamalKeygen, elgamalEnc, elgamalDec,
  msgToGroupElement, groupElementToMsg,
  malleabilityAttack, malleabilityBatch, cpaGame,
} from '../crypto/elgamal.js';

/**
 * ElGamalPanel — PA#16 Interactive Demo
 * "ElGamal Malleability" demo
 */
export default function ElGamalPanel() {
  const [subTab, setSubTab] = useState('encrypt'); // encrypt | malleability | cpa
  const [keys, setKeys] = useState(null);
  const [isRunning, setIsRunning] = useState(false);
  const [mInput, setMInput] = useState('42');
  const [encResult, setEncResult] = useState(null);
  const [decResult, setDecResult] = useState(null);
  const [mallResult, setMallResult] = useState(null);
  const [batchResult, setBatchResult] = useState(null);
  const [cpaResult, setCpaResult] = useState(null);

  const generateKeys = () => {
    const k = elgamalKeygen();
    setKeys(k);
    setEncResult(null); setDecResult(null); setMallResult(null);
  };

  const runEncrypt = () => {
    if (!keys) return;
    const m = BigInt(mInput);
    const result = elgamalEnc(keys.pk, m);
    setEncResult({ ...result, m: m.toString() });
    setDecResult(null);
  };

  const runDecrypt = () => {
    if (!keys || !encResult) return;
    const m = elgamalDec(keys.sk, encResult.c1, encResult.c2);
    setDecResult({ m: m.toString(), original: encResult.m, match: m.toString() === encResult.m });
  };

  const runMall = () => {
    if (!keys) return;
    const m = BigInt(mInput);
    setMallResult(malleabilityAttack(keys.pk, keys.sk, m, 2n));
  };

  const runBatch = () => {
    if (!keys) return;
    setIsRunning(true);
    setTimeout(() => {
      setBatchResult(malleabilityBatch(keys.pk, keys.sk, 20));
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
          <button className={`mode-tab ${subTab === 'encrypt' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('encrypt')}>🔐 Encrypt/Decrypt</button>
          <button className={`mode-tab ${subTab === 'malleability' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('malleability')}>🔓 Malleability</button>
          <button className={`mode-tab ${subTab === 'cpa' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('cpa')}>🎯 IND-CPA</button>
        </div>

        {/* Encrypt/Decrypt */}
        {subTab === 'encrypt' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">ElGamal Encryption & Decryption</h3>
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
                  <button className="demo-btn" onClick={runEncrypt}>🔐 Encrypt</button>
                  <button className="demo-btn demo-btn--secondary" onClick={runDecrypt} disabled={!encResult}>🔓 Decrypt</button>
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
                      <span className="test-result__status">Decryption</span>
                      <span className="test-result__pvalue">{decResult.match ? '✅ Correct' : '❌ Mismatch'}</span>
                    </div>
                    <div className="test-result__detail">
                      <div>Dec(c₁, c₂) = c₂ · (c₁<sup>x</sup>)<sup>-1</sup> = <code>{decResult.m}</code></div>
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
              Decrypts to 2m — without knowing m or x!
            </p>
            {!keys && <p className="demo-comparison__note">⚠️ Generate keys first in Encrypt/Decrypt tab.</p>}
            {keys && (
              <>
                <div className="control-group">
                  <label className="control-label">Plaintext m:</label>
                  <input className="control-input" value={mInput} onChange={e => setMInput(e.target.value)} />
                </div>
                <div className="demo-controls-row">
                  <button className="demo-btn" onClick={runMall}>🔓 Multiply c₂ by 2</button>
                  <button className="demo-btn demo-btn--secondary" onClick={runBatch} disabled={isRunning}>
                    📊 Batch Test (20)
                  </button>
                </div>

                {mallResult && (
                  <div style={{ marginTop: '0.3rem' }}>
                    <div className="test-result test-result--pass">
                      <div className="test-result__header">
                        <span className="test-result__status">Malleability Demo</span>
                        <span className="test-result__pvalue">{mallResult.success ? '⚠️ Exploitable' : 'Failed'}</span>
                      </div>
                      <div className="test-result__detail">
                        <div>Original m: {mallResult.originalM}</div>
                        <div>c₂ (original): <code>{fmt(mallResult.c2_original)}</code></div>
                        <div>c₂ (modified = 2·c₂): <code>{fmt(mallResult.c2_modified)}</code></div>
                        <div>Dec(c₁, c₂) = {mallResult.decOriginal}</div>
                        <div>Dec(c₁, 2·c₂) = <strong>{mallResult.decModified}</strong></div>
                        <div>Expected (2·m) = {mallResult.expected}</div>
                      </div>
                    </div>
                    <div className={`dh-match ${mallResult.success ? 'dh-match--no' : 'dh-match--yes'}`}>
                      {mallResult.note}
                    </div>
                  </div>
                )}

                {batchResult && (
                  <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
                    <div className="test-result__header">
                      <span className="test-result__status">Batch Malleability</span>
                      <span className="test-result__pvalue">Success rate: {batchResult.rate}</span>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {/* IND-CPA */}
        {subTab === 'cpa' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">IND-CPA Game</h3>
            <p className="demo-comparison__note">
              Under DDH, adversary advantage should be ≈ 0. ElGamal is CPA-secure but not CCA-secure.
            </p>
            {!keys && <p className="demo-comparison__note">⚠️ Generate keys first in Encrypt/Decrypt tab.</p>}
            {keys && (
              <>
                <button className="demo-btn" onClick={runCpa} disabled={isRunning}>
                  {isRunning ? '⏳...' : '🎯 Run CPA Game (200 trials)'}
                </button>

                {cpaResult && (
                  <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
                    <div className="test-result__header">
                      <span className="test-result__status">IND-CPA Result</span>
                    </div>
                    <div className="test-result__detail">
                      <div>Trials: {cpaResult.trials}</div>
                      <div>Correct guesses: {cpaResult.correct}</div>
                      <div>Advantage: <strong>{cpaResult.advantage}</strong></div>
                      <div style={{ fontStyle: 'italic', marginTop: '0.2rem' }}>{cpaResult.note}</div>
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
