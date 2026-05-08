import { useState, useMemo } from 'react';
import { hmac, hmacVerify, hmacEufCMA, lengthExtensionVsHMAC, EtH_Enc, EtH_Dec, runHMACCCA2Game, timingAttackDemo, macToCRHFDemo } from '../crypto/hmac.js';
import { bytesToHex, randomKey } from '../crypto/aes.js';

/**
 * HMACPanel — PA#10 Interactive Demo
 * Length-Extension vs HMAC side-by-side, EUF-CMA, Encrypt-then-HMAC CCA, timing.
 */
export default function HMACPanel() {
  const [subTab, setSubTab] = useState('compare'); // compare | eufcma | cca | timing | backward
  const [message, setMessage] = useState('Transfer $100');
  const [suffix, setSuffix] = useState(' to Evil');
  const [hashMode, setHashMode] = useState('dlp'); // dlp | sha256
  const [lenExtResult, setLenExtResult] = useState(null);
  const [eufcmaResult, setEufcmaResult] = useState(null);
  const [forgeryMsg, setForgeryMsg] = useState('forged_message');
  const [forgeryTag, setForgeryTag] = useState('deadbeef');
  const [forgeryResult, setForgeryResult] = useState(null);
  const [ccaResult, setCcaResult] = useState(null);
  const [ethEncResult, setEthEncResult] = useState(null);
  const [timingResult, setTimingResult] = useState(null);
  const [backwardResult, setBackwardResult] = useState(null);

  // Key for demos
  const [keyHex] = useState(() => bytesToHex(randomKey()).slice(0, 16));

  // Live HMAC
  const liveHmac = useMemo(() => {
    try { return hmac(keyHex, message); } catch { return null; }
  }, [keyHex, message]);

  const runLenExt = () => setLenExtResult(lengthExtensionVsHMAC(message));
  const runEufCMA = () => { setEufcmaResult(hmacEufCMA(50)); setForgeryResult(null); };
  const attemptForgery = () => {
    if (eufcmaResult) setForgeryResult(eufcmaResult.attemptForgery(forgeryMsg, forgeryTag));
  };
  const runCCA = () => setCcaResult(runHMACCCA2Game(20));
  const runTiming = () => setTimingResult(timingAttackDemo());
  const runBackward = () => setBackwardResult(macToCRHFDemo());

  const runEncryptDemo = () => {
    const kE = bytesToHex(randomKey());
    const kM = bytesToHex(randomKey());
    const enc = EtH_Enc(kE, kM, message);
    const validDec = EtH_Dec(kE, kM, enc.rHex, enc.cHex, enc.tagHex);
    // Tamper
    const tamperedC = enc.cHex.slice(0, -2) + (enc.cHex.slice(-2) === 'ff' ? '00' : 'ff');
    const tamperedDec = EtH_Dec(kE, kM, enc.rHex, tamperedC, enc.tagHex);
    setEthEncResult({ enc, validDec, tamperedDec, kE, kM });
  };

  return (
    <section className="demo-panel" id="hmac-panel">
      <div className="demo-panel__header demo-panel__header--pa2">
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa demo-panel__badge-pa--2">PA#10</span>
          HMAC & HMAC-Based CCA-Secure Encryption
        </h2>
      </div>
      <div className="demo-panel__body">
        <div className="mode-tabs">
          <button className={`mode-tab ${subTab === 'compare' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('compare')}>🔄 Len-Ext vs HMAC</button>
          <button className={`mode-tab ${subTab === 'eufcma' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('eufcma')}>🛡️ EUF-CMA</button>
          <button className={`mode-tab ${subTab === 'cca' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('cca')}>🔐 Enc-then-HMAC</button>
          <button className={`mode-tab ${subTab === 'timing' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('timing')}>⏱️ Timing</button>
          <button className={`mode-tab ${subTab === 'backward' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('backward')}>↩️ MAC⇒CRHF</button>
        </div>

        {/* Length-Extension vs HMAC */}
        {subTab === 'compare' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Length-Extension vs HMAC — Side-by-Side</h3>
            <div className="control-group">
              <label className="control-label">Message:</label>
              <input className="control-input" value={message} onChange={e => setMessage(e.target.value)} />
            </div>
            <div className="control-group">
              <label className="control-label">Suffix to extend:</label>
              <input className="control-input" value={suffix} onChange={e => setSuffix(e.target.value)} />
            </div>
            <div className="control-group">
              <label className="control-label">Underlying hash:</label>
              <div className="mode-tabs" style={{ marginBottom: '0.3rem' }}>
                <button className={`mode-tab ${hashMode === 'dlp' ? 'mode-tab--active' : ''}`} onClick={() => setHashMode('dlp')}>PA#8 DLP Hash</button>
                <button className={`mode-tab ${hashMode === 'sha256' ? 'mode-tab--active' : ''}`} onClick={() => setHashMode('sha256')}>SHA-256 (placeholder)</button>
              </div>
            </div>
            <button className="demo-btn" onClick={runLenExt}>🔄 Run Comparison</button>

            {liveHmac && (
              <div className="demo-step-mini" style={{ marginTop: '0.4rem' }}>
                <span className="demo-step-mini__label">HMAC tag ({hashMode === 'dlp' ? 'DLP Hash' : 'SHA-256 placeholder'})</span>
                <code className="demo-step-mini__hex">{liveHmac.tagHex}</code>
              </div>
            )}

            {lenExtResult && (
              <div className="mall-comparison">
                {/* Left: Broken H(k∥m) */}
                <div className="mall-side mall-side--malleable">
                  <h4 className="mall-side__title">❌ Naive H(k∥m) — VULNERABLE</h4>
                  <div className="mall-side__detail">
                    <div>Tag: <code>{lenExtResult.naive.tag}</code></div>
                    <div>Extended: <code>{lenExtResult.naive.extendedTag}</code></div>
                    <div>Message: {lenExtResult.naive.extendedMsg}</div>
                    <div className="mall-side__verdict mall-side__verdict--fail" style={{ marginTop: '0.3rem', padding: '0.3rem', background: 'rgba(255,80,80,0.15)', borderRadius: '4px', fontWeight: 700 }}>
                      ⚠️ Forgery SUCCEEDED — attacker computed valid tag without knowing k!
                    </div>
                  </div>
                </div>

                {/* Right: HMAC */}
                <div className="mall-side mall-side--secure">
                  <h4 className="mall-side__title">✅ HMAC_k(m) — SECURE</h4>
                  <div className="mall-side__detail">
                    <div>Tag: <code>{lenExtResult.hmac.tag}</code></div>
                    <div>Attempted extension: <code>{lenExtResult.hmac.attemptedExtension}</code></div>
                    <div>Correct tag: <code>{lenExtResult.hmac.correctExtension}</code></div>
                    <div>Match: {lenExtResult.hmac.extensionMatches ? '❌ YES (bad!)' : '✅ NO (extension fails)'}</div>
                    <div className="mall-side__verdict mall-side__verdict--pass" style={{ marginTop: '0.3rem', padding: '0.3rem', background: 'rgba(80,255,120,0.1)', borderRadius: '4px', fontWeight: 700 }}>
                      🔒 Forgery FAILED — computing HMAC_k(m∥pad∥m') requires k.
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {/* EUF-CMA */}
        {subTab === 'eufcma' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">EUF-CMA Forgery Game (HMAC)</h3>
            <button className="demo-btn" onClick={runEufCMA}>🛡️ Start EUF-CMA (50 signed messages)</button>

            {eufcmaResult && (
              <>
                <div className="signed-list">
                  <div className="signed-list__scroll">
                    {eufcmaResult.signedPairs.slice(0, 10).map((p, i) => (
                      <div key={i} className="signed-list__item">
                        <span className="signed-list__idx">{i + 1}</span>
                        <code className="signed-list__msg">{p.message.slice(0, 30)}</code>
                        <code className="signed-list__tag">{p.tag}</code>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="control-group" style={{ marginTop: '0.5rem' }}>
                  <label className="control-label">Forge message:</label>
                  <input className="control-input" value={forgeryMsg} onChange={e => setForgeryMsg(e.target.value)} />
                </div>
                <div className="control-group">
                  <label className="control-label">Forge tag (hex):</label>
                  <input className="control-input" value={forgeryTag} onChange={e => setForgeryTag(e.target.value)} />
                </div>
                <button className="demo-btn demo-btn--secondary" onClick={attemptForgery}>⚔️ Attempt Forgery</button>

                {forgeryResult && (
                  <div className={`test-result ${forgeryResult.accepted ? 'test-result--fail' : 'test-result--pass'}`}>
                    <div className="test-result__header">
                      <span className={`test-result__status ${forgeryResult.accepted ? 'test-result__status--fail' : ''}`}>
                        {forgeryResult.accepted ? '❌ ACCEPTED' : '✅ REJECTED'}
                      </span>
                    </div>
                    <div className="test-result__detail">{forgeryResult.reason}</div>
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {/* Encrypt-then-HMAC */}
        {subTab === 'cca' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Encrypt-then-HMAC (CCA-Secure)</h3>
            <div className="control-group">
              <label className="control-label">Plaintext:</label>
              <input className="control-input" value={message} onChange={e => setMessage(e.target.value)} />
            </div>
            <div className="demo-controls-row">
              <button className="demo-btn" onClick={runEncryptDemo}>🔐 Encrypt-then-HMAC</button>
              <button className="demo-btn demo-btn--secondary" onClick={runCCA}>🎮 Run CCA2 Game (20 rounds)</button>
            </div>

            {ethEncResult && (
              <>
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">Nonce</span>
                  <code className="demo-step-mini__hex">{ethEncResult.enc.rHex}</code>
                </div>
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">Ciphertext</span>
                  <code className="demo-step-mini__hex">{ethEncResult.enc.cHex.slice(0, 32)}...</code>
                </div>
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">HMAC tag</span>
                  <code className="demo-step-mini__hex">{ethEncResult.enc.tagHex}</code>
                </div>

                <div className="mall-comparison">
                  <div className="mall-side mall-side--secure">
                    <h4 className="mall-side__title">✅ Valid Decryption</h4>
                    <div className="mall-side__detail">
                      <div>Verified: {ethEncResult.validDec.verified ? '✓' : '✗'}</div>
                      <div>Plaintext: <code>{ethEncResult.validDec.message}</code></div>
                    </div>
                  </div>
                  <div className="mall-side mall-side--malleable">
                    <h4 className="mall-side__title">❌ Tampered Ciphertext</h4>
                    <div className="mall-side__detail">
                      <div>Rejected: {ethEncResult.tamperedDec.rejected ? '✓ YES' : '✗ NO'}</div>
                      <div>{ethEncResult.tamperedDec.reason}</div>
                    </div>
                  </div>
                </div>
              </>
            )}

            {ccaResult && (
              <div className="test-result test-result--pass" style={{ marginTop: '0.5rem' }}>
                <div className="test-result__header">
                  <span className="test-result__status">CCA2 Game</span>
                  <span className="test-result__pvalue">Advantage = {ccaResult.advantage}</span>
                </div>
                <div className="test-result__detail">
                  {ccaResult.correctGuesses}/{ccaResult.rounds} correct guesses.
                  <br />{ccaResult.message}
                </div>
              </div>
            )}
          </div>
        )}

        {/* Timing Attack */}
        {subTab === 'timing' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Constant-Time vs Naive Comparison</h3>
            <div style={{ background: 'rgba(255,255,255,0.04)', padding: '0.5rem', borderRadius: '6px', marginBottom: '0.5rem', fontSize: '0.72rem', lineHeight: 1.5 }}>
              <strong>🚨 The Problem:</strong> A naive comparison exits early on the first mismatching byte. 
              An attacker can measure response time to deduce <em>where</em> the first mismatch is, gradually 
              guessing the correct tag byte-by-byte.
              <br/><strong>✅ The Fix:</strong> <code>secureCompare(t1, t2)</code> XORs <em>all</em> bytes and checks if the result is zero. 
              This takes the same time regardless of where bytes differ.
            </div>
            <button className="demo-btn" onClick={runTiming}>⏱️ Run Timing Demo (10k iterations)</button>

            {timingResult && (
              <div style={{ marginTop: '0.5rem' }}>
                <table className="birthday-table">
                  <thead>
                    <tr>
                      <th>Mismatch at byte</th>
                      <th>Naive time (ms)</th>
                      <th>Secure time (ms)</th>
                      <th>Leak indicator</th>
                    </tr>
                  </thead>
                  <tbody>
                    {timingResult.results.map(r => (
                      <tr key={r.mismatchPos}>
                        <td>byte {r.mismatchPos}</td>
                        <td>{r.naiveMs}</td>
                        <td>{r.secureMs}</td>
                        <td style={{ fontWeight: 600 }}>
                          {r.mismatchPos === 0 
                            ? <span style={{ color: 'var(--green)' }}>— baseline</span>
                            : parseFloat(r.naiveMs) > parseFloat(timingResult.results[0].naiveMs) * 1.05
                              ? <span style={{ color: 'var(--red)' }}>⚠️ Leaked ({((parseFloat(r.naiveMs) / parseFloat(timingResult.results[0].naiveMs) - 1) * 100).toFixed(1)}% slower)</span>
                              : <span style={{ color: 'var(--text-muted)' }}>~same</span>
                          }
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <div style={{ marginTop: '0.4rem', padding: '0.4rem', background: 'rgba(255,80,80,0.1)', borderRadius: '4px', fontSize: '0.7rem' }}>
                  <strong>Naive:</strong> Time increases as mismatch moves later in the tag → attacker knows how many leading bytes are correct.<br/>
                  <strong>Secure:</strong> Time is constant regardless of mismatch position → no information leaked.
                </div>
              </div>
            )}
          </div>
        )}

        {/* MAC ⇒ CRHF Backward */}
        {subTab === 'backward' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">MAC ⇒ CRHF (Backward Direction)</h3>
            <p className="demo-comparison__note" style={{ marginBottom: '0.5rem' }}>
              h&apos;(cv, block) = HMAC_k(cv ∥ block). Collision in H&apos; ⟹ HMAC forgery ⟹ breaks MAC.
            </p>
            <button className="demo-btn" onClick={runBackward}>↩️ Run MAC→CRHF Demo</button>

            {backwardResult && (
              <div className="test-result test-result--pass">
                <div className="test-result__header">
                  <span className="test-result__status">✅ MAC-based CRHF</span>
                </div>
                <div className="test-result__detail">
                  <div>Fixed key: <code>{backwardResult.fixedKey}</code></div>
                  <div>Message: "{backwardResult.message}"</div>
                  <div>MAC-CRHF digest: <code>{backwardResult.digestHex}</code></div>
                  <div>Blocks: {backwardResult.blocks}</div>
                  <div style={{ marginTop: '0.3rem', fontStyle: 'italic' }}>{backwardResult.note}</div>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
