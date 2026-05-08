import { useState } from 'react';
import {
  sigKeygen, sign, verify, multiplicativeForgery,
  tamperDemo, eufCmaGame,
} from '../crypto/signatures.js';

/**
 * SignaturePanel — PA#15 Interactive Demo
 * "Sign and Verify Live"
 */
export default function SignaturePanel() {
  const [subTab, setSubTab] = useState('signverify'); // signverify | forgery | eufcma
  const [keys, setKeys] = useState(null);
  const [isGenerating, setIsGenerating] = useState(false);
  const [message, setMessage] = useState('Hello World');
  const [signResult, setSignResult] = useState(null);
  const [verifyResult, setVerifyResult] = useState(null);
  const [tamperResult, setTamperResult] = useState(null);
  const [forgeryResult, setForgeryResult] = useState(null);
  const [eufResult, setEufResult] = useState(null);
  const [m1Input, setM1Input] = useState('42');
  const [m2Input, setM2Input] = useState('7');

  const generateKeys = () => {
    setIsGenerating(true);
    setTimeout(() => {
      setKeys(sigKeygen(128));
      setSignResult(null); setVerifyResult(null); setTamperResult(null);
      setIsGenerating(false);
    }, 50);
  };

  const runSign = () => {
    if (!keys) return;
    const result = sign(keys.sk, message);
    setSignResult(result);
    setVerifyResult(null);
    setTamperResult(null);
  };

  const runVerify = () => {
    if (!keys || !signResult) return;
    setVerifyResult(verify(keys.vk, message, signResult.sigma));
  };

  const runTamper = () => {
    if (!keys) return;
    setTamperResult(tamperDemo(keys.sk, keys.vk, message));
  };

  const runForgery = () => {
    if (!keys) return;
    setIsGenerating(true);
    setTimeout(() => {
      setForgeryResult(multiplicativeForgery(keys.sk, keys.vk, BigInt(m1Input || '42'), BigInt(m2Input || '7')));
      setIsGenerating(false);
    }, 50);
  };

  const runEuf = () => {
    if (!keys) return;
    setIsGenerating(true);
    setTimeout(() => {
      setEufResult(eufCmaGame(keys.sk, keys.vk, 50));
      setIsGenerating(false);
    }, 50);
  };

  const fmt = (v) => {
    if (!v) return '';
    const s = typeof v === 'bigint' ? v.toString(16) : String(v);
    return s.length > 24 ? s.slice(0, 12) + '...' + s.slice(-8) : s;
  };

  return (
    <section className="demo-panel" id="sig-panel">
      <div className="demo-panel__header" style={{ borderLeft: '3px solid #00b894' }}>
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa" style={{ background: '#00b894' }}>PA#15</span>
          Digital Signatures (RSA Hash-then-Sign)
        </h2>
      </div>
      <div className="demo-panel__body">
        <div className="mode-tabs">
          <button className={`mode-tab ${subTab === 'signverify' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('signverify')}>✍️ Sign & Verify</button>
          <button className={`mode-tab ${subTab === 'forgery' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('forgery')}>⚠️ Forgery</button>
          <button className={`mode-tab ${subTab === 'eufcma' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('eufcma')}>🎮 EUF-CMA</button>
        </div>

        {/* Sign & Verify */}
        {subTab === 'signverify' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Sign and Verify</h3>
            <button className="demo-btn" onClick={generateKeys} disabled={isGenerating}>
              {isGenerating ? '⏳...' : '🔑 Generate Signing Keys (128-bit RSA)'}
            </button>

            {keys && (
              <>
                <div className="demo-step-mini" style={{ marginTop: '0.3rem' }}>
                  <span className="demo-step-mini__label">vk (N, e)</span>
                  <code className="demo-step-mini__hex">{fmt(keys.vk.N)}, e={keys.vk.e.toString()}</code>
                </div>

                <div className="control-group" style={{ marginTop: '0.3rem' }}>
                  <label className="control-label">Message:</label>
                  <input className="control-input" value={message} onChange={e => setMessage(e.target.value)} />
                </div>

                <div className="demo-controls-row">
                  <button className="demo-btn" onClick={runSign}>✍️ Sign</button>
                  <button className="demo-btn demo-btn--secondary" onClick={runVerify} disabled={!signResult}>✅ Verify</button>
                  <button className="demo-btn demo-btn--secondary" onClick={runTamper}>🔨 Tamper</button>
                </div>

                {signResult && (
                  <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
                    <div className="test-result__header">
                      <span className="test-result__status">Signature Generated</span>
                    </div>
                    <div className="test-result__detail">
                      <div>H(m): <code>{signResult.hashHex}</code></div>
                      <div>σ = H(m)<sup>d</sup> mod N: <code>{fmt(signResult.sigma)}</code></div>
                    </div>
                  </div>
                )}

                {verifyResult && (
                  <div className={`test-result ${verifyResult.valid ? 'test-result--pass' : 'test-result--fail'}`} style={{ marginTop: '0.3rem' }}>
                    <div className="test-result__header">
                      <span className="test-result__status">{verifyResult.valid ? '✅ VALID' : '❌ INVALID'}</span>
                    </div>
                    <div className="test-result__detail">
                      <div>σ<sup>e</sup> mod N: <code>{verifyResult.checkHex}</code></div>
                      <div>H(m): <code>{verifyResult.hashHex}</code></div>
                      <div>Match: {verifyResult.match ? 'Yes ✓' : 'No ✗'}</div>
                    </div>
                  </div>
                )}

                {tamperResult && (
                  <div style={{ marginTop: '0.3rem' }}>
                    <div className="mall-comparison">
                      <div className="mall-side mall-side--secure">
                        <h4 className="mall-side__title">Original</h4>
                        <div className="mall-side__detail">
                          <div>"{tamperResult.original}"</div>
                          <div className="mall-side__verdict mall-side__verdict--pass">
                            {tamperResult.originalValid ? '✅ Valid' : '❌ Invalid'}
                          </div>
                        </div>
                      </div>
                      <div className="mall-side mall-side--malleable">
                        <h4 className="mall-side__title">Tampered</h4>
                        <div className="mall-side__detail">
                          <div>"{tamperResult.tampered}"</div>
                          <div className={`mall-side__verdict ${tamperResult.tamperedValid ? 'mall-side__verdict--fail' : 'mall-side__verdict--pass'}`}>
                            {tamperResult.tamperedValid ? '⚠️ Valid (bad!)' : '✅ Rejected'}
                          </div>
                        </div>
                      </div>
                    </div>
                    <div className="demo-comparison__note" style={{ marginTop: '0.2rem' }}>{tamperResult.note}</div>
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {/* Multiplicative Forgery */}
        {subTab === 'forgery' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Multiplicative Forgery — Raw RSA vs Hash-then-Sign</h3>
            <p className="demo-comparison__note">
              Raw RSA: σ₁·σ₂ = (m₁·m₂)<sup>d</sup> — existential forgery without knowing d.
              Hash-then-sign defeats this because H is not multiplicative.
            </p>
            {!keys && <p className="demo-comparison__note">⚠️ Generate keys first in Sign & Verify tab.</p>}
            {keys && (
              <>
                <div className="control-group">
                  <label className="control-label">m₁ (integer):</label>
                  <input className="control-input" value={m1Input} onChange={e => setM1Input(e.target.value)} />
                </div>
                <div className="control-group">
                  <label className="control-label">m₂ (integer):</label>
                  <input className="control-input" value={m2Input} onChange={e => setM2Input(e.target.value)} />
                </div>
                <button className="demo-btn" onClick={runForgery} disabled={isGenerating}>
                  ⚠️ Run Multiplicative Forgery
                </button>

                {forgeryResult && (
                  <div style={{ marginTop: '0.5rem' }}>
                    <div className="mall-comparison">
                      <div className="mall-side mall-side--malleable">
                        <h4 className="mall-side__title">❌ Raw RSA (No Hash)</h4>
                        <div className="mall-side__detail">
                          <div>m₁ = {forgeryResult.m1}, m₂ = {forgeryResult.m2}</div>
                          <div>m₁·m₂ = {forgeryResult.mProduct}</div>
                          <div>σ₁ = {forgeryResult.sigma1}</div>
                          <div>σ₂ = {forgeryResult.sigma2}</div>
                          <div>σ_forged = σ₁·σ₂ = {forgeryResult.sigmaForged}</div>
                          <div className={`mall-side__verdict ${forgeryResult.forgedValid ? 'mall-side__verdict--fail' : 'mall-side__verdict--pass'}`}>
                            {forgeryResult.note}
                          </div>
                        </div>
                      </div>
                      <div className="mall-side mall-side--secure">
                        <h4 className="mall-side__title">✅ Hash-then-Sign</h4>
                        <div className="mall-side__detail">
                          <div>H(m₁·m₂) ≠ H(m₁)·H(m₂)?</div>
                          <div className={`mall-side__verdict ${forgeryResult.hashIsHomomorphic ? 'mall-side__verdict--fail' : 'mall-side__verdict--pass'}`}>
                            {forgeryResult.hashNote}
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {/* EUF-CMA Game */}
        {subTab === 'eufcma' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">EUF-CMA Signing Oracle Game</h3>
            <p className="demo-comparison__note">
              Adversary queries signing oracle 50 times, then attempts 5 forgeries.
              Without the private key, all forgery attempts should fail.
            </p>
            {!keys && <p className="demo-comparison__note">⚠️ Generate keys first in Sign & Verify tab.</p>}
            {keys && (
              <>
                <button className="demo-btn" onClick={runEuf} disabled={isGenerating}>
                  🎮 Run EUF-CMA Game
                </button>

                {eufResult && (
                  <div style={{ marginTop: '0.5rem' }}>
                    <div className="test-result test-result--pass" style={{ marginBottom: '0.3rem' }}>
                      <div className="test-result__header">
                        <span className="test-result__status">Oracle Queries: {eufResult.queries}</span>
                      </div>
                      <div className="test-result__detail">
                        {eufResult.oracleResponses.map((r, i) => (
                          <div key={i} style={{ fontSize: '0.65rem' }}>
                            Q{r.query}: "{r.message.slice(0, 25)}..." → σ={r.sigma}
                          </div>
                        ))}
                        {eufResult.queries > 5 && <div style={{ fontSize: '0.65rem' }}>... ({eufResult.queries - 5} more)</div>}
                      </div>
                    </div>

                    <div className={`test-result ${eufResult.anyForged ? 'test-result--fail' : 'test-result--pass'}`}>
                      <div className="test-result__header">
                        <span className="test-result__status">Forgery Attempts</span>
                      </div>
                      <div className="test-result__detail">
                        {eufResult.forgeAttempts.map((a, i) => (
                          <div key={i} style={{ fontSize: '0.65rem' }}>
                            Attempt {i + 1}: {a.valid ? '⚠️ ACCEPTED' : '❌ Rejected'}
                          </div>
                        ))}
                        <div style={{ marginTop: '0.2rem', fontWeight: 600 }}>{eufResult.note}</div>
                      </div>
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
