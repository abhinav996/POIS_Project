import { useState } from 'react';
import {
  ccaPkcKeygen, ccaEncrypt, ccaDecrypt,
  cca2Game, ccaContrastDemo, getLineage,
} from '../crypto/ccaPkc.js';
import { msgToGroupElement, groupElementToMsg } from '../crypto/elgamal.js';

/**
 * CcaPkcPanel — PA#17 Interactive Demo
 * "CCA Malleability Blocked" — two side-by-side panels
 */
export default function CcaPkcPanel() {
  const [subTab, setSubTab] = useState('contrast'); // contrast | cca2 | lineage
  const [keyBundle, setKeyBundle] = useState(null);
  const [isRunning, setIsRunning] = useState(false);
  const [contrastResult, setContrastResult] = useState(null);
  const [cca2Result, setCca2Result] = useState(null);
  const [message, setMessage] = useState('42');

  const generateKeys = () => {
    setIsRunning(true);
    setTimeout(() => {
      setKeyBundle(ccaPkcKeygen(128));
      setContrastResult(null); setCca2Result(null);
      setIsRunning(false);
    }, 50);
  };

  const runContrast = () => {
    if (!keyBundle) return;
    setIsRunning(true);
    setTimeout(() => {
      setContrastResult(ccaContrastDemo(keyBundle));
      setIsRunning(false);
    }, 50);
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
    return v.length > 20 ? v.slice(0, 10) + '...' + v.slice(-8) : v;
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
          <button className={`mode-tab ${subTab === 'contrast' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('contrast')}>🔒 CCA Contrast</button>
          <button className={`mode-tab ${subTab === 'cca2' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('cca2')}>🎮 CCA2 Game</button>
          <button className={`mode-tab ${subTab === 'lineage' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('lineage')}>🌳 Lineage</button>
        </div>

        {/* CCA Contrast: ElGamal vs Encrypt-then-Sign */}
        {subTab === 'contrast' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">CCA Malleability Blocked</h3>
            <p className="demo-comparison__note">
              Left: Plain ElGamal — tampered ciphertext decrypts to 2m (CCA exploit).
              Right: Encrypt-then-Sign — tampered ciphertext has invalid signature, decryption aborted (⊥).
            </p>

            <button className="demo-btn" onClick={generateKeys} disabled={isRunning}>
              {isRunning ? '⏳...' : '🔑 Generate CCA Key Bundle'}
            </button>

            {keyBundle && (
              <>
                <button className="demo-btn" onClick={runContrast} disabled={isRunning} style={{ marginTop: '0.3rem' }}>
                  {isRunning ? '⏳...' : '💥 Run Tamper Comparison'}
                </button>

                {contrastResult && (
                  <div className="mall-comparison" style={{ marginTop: '0.5rem' }}>
                    {/* Left: Plain ElGamal */}
                    <div className="mall-side mall-side--malleable">
                      <h4 className="mall-side__title">❌ Plain ElGamal (PA#16)</h4>
                      <div className="mall-side__detail">
                        <div>Original m: {contrastResult.message}</div>
                        <div>c₂ (orig): <code>{fmt(contrastResult.elgamal.c2_original)}</code></div>
                        <div>c₂ (tampered = 2·c₂): <code>{fmt(contrastResult.elgamal.c2_tampered)}</code></div>
                        <div>Dec(tampered): <strong>{contrastResult.elgamal.dec_tampered}</strong></div>
                        <div>Expected 2m: {contrastResult.elgamal.expected_2m}</div>
                        <div className={`mall-side__verdict ${contrastResult.elgamal.exploit_works ? 'mall-side__verdict--fail' : 'mall-side__verdict--pass'}`}>
                          {contrastResult.elgamal.note}
                        </div>
                      </div>
                    </div>

                    {/* Right: Encrypt-then-Sign */}
                    <div className="mall-side mall-side--secure">
                      <h4 className="mall-side__title">✅ Encrypt-then-Sign (PA#17)</h4>
                      <div className="mall-side__detail">
                        <div>σ: <code>{fmt(contrastResult.ccaPkc.sigma)}</code></div>
                        <div>Original decrypts: {contrastResult.ccaPkc.original_decrypts ? '✅ Yes' : '❌ No'}</div>
                        <div>Tampered result: <strong>{contrastResult.ccaPkc.tampered_rejected ? '⊥ (Rejected)' : 'Accepted?!'}</strong></div>
                        <div className={`mall-side__verdict ${contrastResult.ccaPkc.tampered_rejected ? 'mall-side__verdict--pass' : 'mall-side__verdict--fail'}`}>
                          {contrastResult.ccaPkc.note}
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
            {!keyBundle && <p className="demo-comparison__note">⚠️ Generate keys first in CCA Contrast tab.</p>}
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

        {/* Lineage */}
        {subTab === 'lineage' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Full Dependency Chain (Task 5)</h3>
            <p className="demo-comparison__note">
              No library substitutions at any layer. All cryptographic primitives are hand-implemented.
            </p>
            <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
              <div className="test-result__detail">
                <pre style={{ fontFamily: 'var(--font-mono)', fontSize: '0.7rem', lineHeight: '1.4', margin: 0, whiteSpace: 'pre-wrap' }}>
{lineage.chain.join('\n')}
                </pre>
                <div style={{ marginTop: '0.3rem', fontStyle: 'italic', fontSize: '0.65rem' }}>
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
