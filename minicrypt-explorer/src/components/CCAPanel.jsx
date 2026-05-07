import { useState, useMemo } from 'react';
import { CCA_Enc, CCA_Dec, malleabilityDemo, runCCA2Game, keySeparationDemo } from '../crypto/cca.js';
import { Enc, Dec } from '../crypto/cpa.js';
import { bytesToHex, hexToBytes, randomKey } from '../crypto/aes.js';

/**
 * CCAPanel — PA#6 Interactive Demo
 * "Malleability Attack Panel" — side-by-side CPA vs CCA.
 */
export default function CCAPanel() {
  const [kE] = useState(() => bytesToHex(randomKey()));
  const [kM] = useState(() => bytesToHex(randomKey()));
  const [plaintext, setPlaintext] = useState('Transfer $100 to Alice');
  const [flipPos, setFlipPos] = useState(10);
  const [mallResult, setMallResult] = useState(null);
  const [cca2Result, setCCA2Result] = useState(null);
  const [keySepResult, setKeySepResult] = useState(null);
  const [subTab, setSubTab] = useState('mall');

  // Enc/Dec demo
  const ccaEnc = useMemo(() => {
    try { return CCA_Enc(kE, kM, plaintext); } catch { return null; }
  }, [kE, kM, plaintext]);

  const ccaDec = useMemo(() => {
    if (!ccaEnc) return null;
    try { return CCA_Dec(kE, kM, ccaEnc.rHex, ccaEnc.cHex, ccaEnc.tagHex); } catch { return null; }
  }, [kE, kM, ccaEnc]);

  const handleMalleability = () => {
    const result = malleabilityDemo(plaintext, flipPos);
    setMallResult(result);
  };

  const handleCCA2 = () => {
    const result = runCCA2Game(20);
    setCCA2Result(result);
  };

  const handleKeySep = () => {
    const result = keySeparationDemo();
    setKeySepResult(result);
  };

  return (
    <section className="demo-panel" id="cca-panel">
      <div className="demo-panel__header demo-panel__header--pa2">
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa demo-panel__badge-pa--2">PA#6</span>
          CCA-Secure Encryption (Encrypt-then-MAC)
        </h2>
      </div>
      <div className="demo-panel__body">
        {/* Sub-tabs */}
        <div className="mode-tabs">
          <button className={`mode-tab ${subTab === 'mall' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('mall')}>🔨 Malleability</button>
          <button className={`mode-tab ${subTab === 'cca2' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('cca2')}>🎲 CCA2 Game</button>
          <button className={`mode-tab ${subTab === 'keysep' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('keysep')}>🔑 Key Separation</button>
        </div>

        {/* Enc/Dec Demo */}
        <div className="demo-steps">
          <h3 className="demo-steps__title">Encrypt-then-MAC Demo</h3>
          <div className="control-group">
            <label className="control-label">Plaintext:</label>
            <input className="control-input" value={plaintext} onChange={e => setPlaintext(e.target.value)} spellCheck="false" />
          </div>
          {ccaEnc && (
            <>
              <div className="demo-step-mini"><span className="demo-step-mini__label">Nonce r</span><code className="demo-step-mini__hex">{ccaEnc.rHex}</code></div>
              <div className="demo-step-mini"><span className="demo-step-mini__label">C_E</span><code className="demo-step-mini__hex">{ccaEnc.cHex}</code></div>
              <div className="demo-step-mini"><span className="demo-step-mini__label">MAC tag t</span><code className="demo-step-mini__hex" style={{ color: 'var(--gold)' }}>{ccaEnc.tagHex}</code></div>
            </>
          )}
          {ccaDec && (
            <div className="demo-output">
              <div className="demo-output__hex-box demo-output__hex-box--highlight">
                <code>{ccaDec.verified ? '✓ MAC verified. ' : '⊥ MAC FAILED. '}{ccaDec.message || ccaDec.reason}</code>
              </div>
            </div>
          )}
        </div>

        {/* Malleability Tab */}
        {subTab === 'mall' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Malleability Attack — CPA vs CCA</h3>
            <div className="control-group">
              <label className="control-label">Flip bit at byte position:</label>
              <input className="control-input" type="number" min="0" max="31" value={flipPos} onChange={e => setFlipPos(parseInt(e.target.value) || 0)} />
            </div>
            <button className="demo-btn" onClick={handleMalleability}>🔨 Run Bit-Flip Attack</button>

            {mallResult && (
              <div className="mall-comparison">
                {/* CPA Side */}
                <div className="mall-side mall-side--cpa">
                  <h4 className="mall-side__title">❌ CPA-Only (PA#3) — MALLEABLE</h4>
                  <div className="demo-step-mini">
                    <span className="demo-step-mini__label">Original</span>
                    <code className="demo-step-mini__hex demo-step-mini__bit">{mallResult.cpa.originalDecrypt}</code>
                  </div>
                  <div className="demo-step-mini demo-step-mini--wrong">
                    <span className="demo-step-mini__label">Flipped</span>
                    <code className="demo-step-mini__hex demo-step-mini__bit">{mallResult.cpa.flippedDecrypt}</code>
                  </div>
                  <p className="demo-comparison__note">{mallResult.cpa.note}</p>
                </div>

                {/* CCA Side */}
                <div className="mall-side mall-side--cca">
                  <h4 className="mall-side__title">✅ CCA / Encrypt-then-MAC (PA#6) — SECURE</h4>
                  <div className="demo-step-mini">
                    <span className="demo-step-mini__label">Original</span>
                    <code className="demo-step-mini__hex demo-step-mini__bit">{mallResult.cca.originalDecrypt}</code>
                  </div>
                  <div className="demo-step-mini demo-step-mini--correct">
                    <span className="demo-step-mini__label">Flipped</span>
                    <code className="demo-step-mini__hex demo-step-mini__bit" style={{ color: 'var(--red)' }}>
                      {mallResult.cca.flippedRejected ? '⊥ — REJECTED (MAC verification failed)' : mallResult.cca.flippedDecrypt}
                    </code>
                  </div>
                  <p className="demo-comparison__note">{mallResult.cca.note}</p>
                </div>
              </div>
            )}
          </div>
        )}

        {/* CCA2 Game Tab */}
        {subTab === 'cca2' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">IND-CCA2 Game Simulation</h3>
            <p className="demo-comparison__note" style={{ marginBottom: '0.5rem' }}>
              Adversary has encryption AND decryption oracles. But MAC rejection makes decryption oracle useless.
            </p>
            <button className="demo-btn" onClick={handleCCA2}>⚡ Run CCA2 Game (20 rounds)</button>
            {cca2Result && (
              <div className={`test-result ${cca2Result.advantage < 0.3 ? 'test-result--pass' : 'test-result--fail'}`}>
                <div className="test-result__header">
                  <span className={`test-result__status ${cca2Result.advantage < 0.3 ? '' : 'test-result__status--fail'}`}>
                    {cca2Result.advantage < 0.3 ? '✅ CCA2-SECURE' : '❌ BROKEN'}
                  </span>
                  <span className="test-result__pvalue">Advantage = {cca2Result.advantage}</span>
                </div>
                <div className="test-result__detail">{cca2Result.message}</div>
              </div>
            )}
          </div>
        )}

        {/* Key Separation Tab */}
        {subTab === 'keysep' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Key Separation — k_E ≠ k_M</h3>
            <button className="demo-btn" onClick={handleKeySep}>🔑 Run Key Separation Demo</button>
            {keySepResult && (
              <>
                <div className="test-result test-result--pass">
                  <div className="test-result__header">
                    <span className="test-result__status">✅ Independent Keys</span>
                  </div>
                  <div className="test-result__detail">
                    <div>k_E: <code>{keySepResult.independent.kE.slice(0, 16)}...</code></div>
                    <div>k_M: <code>{keySepResult.independent.kM.slice(0, 16)}...</code></div>
                    <div>Decrypted: "{keySepResult.independent.decrypted}"</div>
                  </div>
                </div>
                <div className="test-result test-result--fail">
                  <div className="test-result__header">
                    <span className="test-result__status test-result__status--fail">⚠️ Shared Key (Dangerous)</span>
                  </div>
                  <div className="test-result__detail">
                    <div>k = k_E = k_M: <code>{keySepResult.shared.k.slice(0, 16)}...</code></div>
                    <div>Decrypted: "{keySepResult.shared.decrypted}"</div>
                    <div style={{ marginTop: '0.3rem', fontStyle: 'italic' }}>{keySepResult.shared.warning}</div>
                  </div>
                </div>
              </>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
