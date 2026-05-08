import { useState } from 'react';
import {
  crt, rsaDecCRT, verifyCRTDecryption, benchDecryption,
  hastadDemo, hastadPaddedDemo,
} from '../crypto/crt.js';
import { rsaKeygen, rsaEncrypt, rsaDecrypt, msgToBigInt, bigIntToMsg } from '../crypto/rsa.js';

/**
 * CRTPanel — PA#14 Interactive Demo
 * "Håstad Broadcast Attack Visualiser"
 * - CRT solver, Garner's decryption, performance comparison
 * - Håstad's attack with 3 recipients
 * - PKCS padding defeats attack toggle
 */
export default function CRTPanel() {
  const [subTab, setSubTab] = useState('hastad'); // hastad | garner | crt
  const [message, setMessage] = useState('Hi');
  const [isRunning, setIsRunning] = useState(false);

  // Håstad state
  const [hastadResult, setHastadResult] = useState(null);
  const [cubeRootResult, setCubeRootResult] = useState(null);
  const [paddedResult, setPaddedResult] = useState(null);
  const [paddedCubeResult, setPaddedCubeResult] = useState(null);
  const [usePadding, setUsePadding] = useState(false);

  // Garner state
  const [garnerKeys, setGarnerKeys] = useState(null);
  const [verifyResult, setVerifyResult] = useState(null);
  const [benchResult, setBenchResult] = useState(null);

  // CRT solver state
  const [crtInputs, setCrtInputs] = useState([
    { a: '2', n: '3' },
    { a: '3', n: '5' },
    { a: '2', n: '7' },
  ]);
  const [crtResult, setCrtResult] = useState(null);

  const runHastad = () => {
    setIsRunning(true);
    setTimeout(() => {
      try {
        const result = hastadDemo(message, 64);
        setHastadResult(result);
      } catch (e) {
        setHastadResult({ error: e.message });
      }
      setIsRunning(false);
    }, 50);
  };

  const runPadded = () => {
    setIsRunning(true);
    setTimeout(() => {
      try {
        const result = hastadPaddedDemo(message, 128);
        setPaddedResult(result);
      } catch (e) {
        setPaddedResult({ error: e.message });
      }
      setIsRunning(false);
    }, 50);
  };

  const generateGarnerKeys = () => {
    setIsRunning(true);
    setTimeout(() => {
      const k = rsaKeygen(128);
      setGarnerKeys(k);
      setVerifyResult(null);
      setBenchResult(null);
      setIsRunning(false);
    }, 50);
  };

  const runVerify = () => {
    if (!garnerKeys) return;
    setVerifyResult(verifyCRTDecryption(garnerKeys, 100));
  };

  const runBench = () => {
    if (!garnerKeys) return;
    setIsRunning(true);
    setTimeout(() => {
      setBenchResult(benchDecryption(garnerKeys, 1000));
      setIsRunning(false);
    }, 50);
  };

  const solveCRT = () => {
    try {
      const residues = crtInputs.map(c => BigInt(c.a));
      const moduli = crtInputs.map(c => BigInt(c.n));
      const result = crt(residues, moduli);
      setCrtResult({ x: result.x.toString(), N: result.N.toString(), steps: result.steps });
    } catch (e) {
      setCrtResult({ error: e.message });
    }
  };

  const updateCrtInput = (idx, field, val) => {
    const next = [...crtInputs];
    next[idx] = { ...next[idx], [field]: val };
    setCrtInputs(next);
  };

  const addCrtRow = () => setCrtInputs([...crtInputs, { a: '0', n: '11' }]);
  const removeCrtRow = (idx) => setCrtInputs(crtInputs.filter((_, i) => i !== idx));

  const fmt = (v) => {
    if (!v) return '';
    return v.length > 24 ? v.slice(0, 12) + '...' + v.slice(-8) : v;
  };

  return (
    <section className="demo-panel" id="crt-panel">
      <div className="demo-panel__header demo-panel__header--pa6">
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa demo-panel__badge-pa--6">PA#14</span>
          CRT & Håstad's Broadcast Attack
        </h2>
      </div>
      <div className="demo-panel__body">
        <div className="mode-tabs">
          <button className={`mode-tab ${subTab === 'hastad' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('hastad')}>💥 Håstad Attack</button>
          <button className={`mode-tab ${subTab === 'garner' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('garner')}>⚡ Garner's CRT-RSA</button>
          <button className={`mode-tab ${subTab === 'crt' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('crt')}>🧮 CRT Solver</button>
        </div>

        {/* Håstad Attack */}
        {subTab === 'hastad' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Håstad's Broadcast Attack (e = 3)</h3>
            <p className="demo-comparison__note">
              Same message m encrypted to 3 recipients with e=3. Attacker uses CRT to recover m³, then takes cube root.
            </p>

            <div className="control-group">
              <label className="control-label">Message (short, e.g. "Hi"):</label>
              <input className="control-input" value={message} onChange={e => setMessage(e.target.value)} />
            </div>

            <div className="demo-controls-row">
              <button className="demo-btn" onClick={runHastad} disabled={isRunning}>
                {isRunning ? '⏳ Running...' : '💥 Run CRT (Step 1)'}
              </button>
              <button className="demo-btn demo-btn--secondary" onClick={() => {
                if (hastadResult && hastadResult.attack) setCubeRootResult({ m: hastadResult.attack.m, recovered: hastadResult.attack.recovered, success: hastadResult.attack.success });
              }} disabled={!hastadResult || hastadResult.error}>
                ∛ Cube Root (Step 2)
              </button>
            </div>
            <div className="demo-controls-row" style={{ marginTop: '0.3rem' }}>
              <button className="demo-btn demo-btn--secondary" onClick={runPadded} disabled={isRunning}>
                🔒 Run with PKCS Padding
              </button>
              <button className="demo-btn demo-btn--secondary" onClick={() => {
                if (paddedResult && !paddedResult.error) setPaddedCubeResult({ cubeRootIsExact: paddedResult.cubeRootIsExact, attackRecovered: paddedResult.attackRecovered });
              }} disabled={!paddedResult || paddedResult.error}>
                ∛ Cube Root (PKCS)
              </button>
            </div>

            {/* Textbook Attack Result */}
            {hastadResult && !hastadResult.error && (
              <div style={{ marginTop: '0.5rem' }}>
                <div className="dh-mitm-grid">
                  {hastadResult.keys.map((k, i) => (
                    <div key={i} className="mall-side mall-side--secure">
                      <h4 className="mall-side__title">📬 Recipient {i + 1}</h4>
                      <div className="dh-result__row"><span>N:</span><code>{fmt(k.N)}</code></div>
                      <div className="dh-result__row"><span>c = m³ mod N:</span><code>{fmt(k.c)}</code></div>
                    </div>
                  ))}
                </div>

                <div className="mall-side mall-side--malleable" style={{ marginTop: '0.5rem' }}>
                  <h4 className="mall-side__title">🕵️ Attacker — CRT Result</h4>
                  <div className="dh-result__row"><span>CRT → m³ =</span><code>{fmt(hastadResult.attack.mPowE)}</code></div>
                  {!cubeRootResult && (
                    <div style={{ color: 'var(--gold)', fontWeight: 600, marginTop: '0.3rem' }}>
                      👆 Click "∛ Cube Root" to recover plaintext...
                    </div>
                  )}
                </div>

                {cubeRootResult && (
                  <div style={{ marginTop: '0.3rem' }}>
                    <div className="mall-side mall-side--malleable">
                      <h4 className="mall-side__title">∛ Cube Root Result</h4>
                      <div className="dh-result__row"><span>∛(m³) =</span><code>{cubeRootResult.m?.toString()}</code></div>
                      <div className="dh-result__row dh-result__row--key"><span>Recovered:</span><code>"{cubeRootResult.recovered}"</code></div>
                    </div>
                    <div className={`dh-match ${cubeRootResult.success ? 'dh-match--no' : 'dh-match--yes'}`}>
                      {cubeRootResult.success
                        ? `⚠️ Attack SUCCEEDED: plaintext "${cubeRootResult.recovered}" recovered without any private key!`
                        : '✅ Attack failed.'}
                    </div>
                  </div>
                )}

                <div className="demo-step-mini" style={{ marginTop: '0.3rem' }}>
                  <span className="demo-step-mini__label">Max safe message</span>
                  <code className="demo-step-mini__hex">{hastadResult.maxMessageBytes} bytes for these moduli</code>
                </div>
              </div>
            )}
            {hastadResult?.error && (
              <div className="test-result test-result--fail" style={{ marginTop: '0.5rem' }}>
                <div className="test-result__detail">{hastadResult.error}</div>
              </div>
            )}

            {paddedResult && !paddedResult.error && (
              <div style={{ marginTop: '0.5rem' }}>
                <div className="mall-side mall-side--secure">
                  <h4 className="mall-side__title">🔒 PKCS#1 v1.5 — CRT Result</h4>
                  <div className="dh-result__row"><span>Padding differ:</span><code>{paddedResult.paddingsDiffer ? 'Yes ✓' : 'No'}</code></div>
                  {paddedResult.ps.map((p, i) => (
                    <div key={i} className="dh-result__row"><span>PS[{i}]:</span><code>{p.ps}</code></div>
                  ))}
                  {!paddedCubeResult && (
                    <div style={{ color: 'var(--gold)', fontWeight: 600, marginTop: '0.3rem' }}>
                      👆 Click "∛ Cube Root (PKCS)" to attempt recovery...
                    </div>
                  )}
                </div>

                {paddedCubeResult && (
                  <div style={{ marginTop: '0.3rem' }}>
                    <div className="mall-side mall-side--secure">
                      <h4 className="mall-side__title">∛ Cube Root (PKCS)</h4>
                      <div className="dh-result__row"><span>Cube root exact:</span><code>{paddedCubeResult.cubeRootIsExact ? 'Yes' : 'No ✗'}</code></div>
                      <div className="dh-result__row"><span>Recovered:</span><code>"{paddedCubeResult.attackRecovered}"</code></div>
                    </div>
                    <div className={`dh-match ${paddedResult.failed ? 'dh-match--yes' : 'dh-match--no'}`}>
                      {paddedResult.note}
                    </div>
                  </div>
                )}
              </div>
            )}
            {paddedResult?.error && (
              <div className="test-result test-result--fail" style={{ marginTop: '0.5rem' }}>
                <div className="test-result__detail">{paddedResult.error}</div>
              </div>
            )}
          </div>
        )}

        {/* Garner's CRT-RSA */}
        {subTab === 'garner' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Garner's CRT-Based RSA Decryption</h3>
            <p className="demo-comparison__note">
              Decrypt mod p and mod q separately, then recombine. ~4× faster than standard.
            </p>

            <button className="demo-btn" onClick={generateGarnerKeys} disabled={isRunning}>
              {isRunning ? '⏳ Generating...' : '🔑 Generate 128-bit Keys'}
            </button>

            {garnerKeys && (
              <>
                <div className="demo-step-mini" style={{ marginTop: '0.3rem' }}>
                  <span className="demo-step-mini__label">N</span>
                  <code className="demo-step-mini__hex">{garnerKeys.N.toString(16)}</code>
                </div>

                <div className="demo-controls-row" style={{ marginTop: '0.3rem' }}>
                  <button className="demo-btn" onClick={runVerify}>✅ Verify (100 msgs)</button>
                  <button className="demo-btn demo-btn--secondary" onClick={runBench} disabled={isRunning}>
                    📊 Benchmark (1000 dec)
                  </button>
                </div>

                {verifyResult && (
                  <div className={`test-result ${verifyResult.allMatch ? 'test-result--pass' : 'test-result--fail'}`} style={{ marginTop: '0.3rem' }}>
                    <div className="test-result__header">
                      <span className="test-result__status">Correctness</span>
                      <span className="test-result__pvalue">
                        {verifyResult.allMatch ? `✅ All ${verifyResult.tests} match` : '❌ Mismatch found'}
                      </span>
                    </div>
                  </div>
                )}

                {benchResult && (
                  <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
                    <div className="test-result__header">
                      <span className="test-result__status">Performance ({benchResult.keyBits}-bit key)</span>
                    </div>
                    <div className="test-result__detail">
                      <div>Standard: {benchResult.standardMs} ms ({benchResult.numDecryptions} ops)</div>
                      <div>CRT (Garner): {benchResult.crtMs} ms ({benchResult.numDecryptions} ops)</div>
                      <div><strong>Speedup: {benchResult.speedup}</strong></div>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {/* CRT Solver */}
        {subTab === 'crt' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Chinese Remainder Theorem Solver</h3>
            <p className="demo-comparison__note">
              Given x ≡ aᵢ (mod nᵢ) with pairwise coprime nᵢ, find unique x mod ∏nᵢ.
            </p>

            <div className="crt-inputs">
              {crtInputs.map((inp, i) => (
                <div key={i} className="crt-input-row">
                  <span className="crt-input-label">x ≡</span>
                  <input className="control-input crt-input-field" value={inp.a}
                    onChange={e => updateCrtInput(i, 'a', e.target.value)} />
                  <span className="crt-input-label">(mod</span>
                  <input className="control-input crt-input-field" value={inp.n}
                    onChange={e => updateCrtInput(i, 'n', e.target.value)} />
                  <span className="crt-input-label">)</span>
                  {crtInputs.length > 2 && (
                    <button className="crt-remove-btn" onClick={() => removeCrtRow(i)}>✕</button>
                  )}
                </div>
              ))}
            </div>

            <div className="demo-controls-row" style={{ marginTop: '0.3rem' }}>
              <button className="demo-btn demo-btn--secondary" onClick={addCrtRow}>+ Add Congruence</button>
              <button className="demo-btn" onClick={solveCRT}>🧮 Solve CRT</button>
            </div>

            {crtResult && !crtResult.error && (
              <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
                <div className="test-result__header">
                  <span className="test-result__status">x = {crtResult.x}</span>
                  <span className="test-result__pvalue">mod {crtResult.N}</span>
                </div>
                <div className="test-result__detail">
                  {crtResult.steps.map((s, i) => (
                    <div key={i} style={{ fontSize: '0.68rem' }}>
                      i={s.i}: a={s.ai}, n={s.ni}, M={fmt(s.Mi)}, M⁻¹={fmt(s.MiInv)}, term={fmt(s.term)}
                    </div>
                  ))}
                </div>
              </div>
            )}
            {crtResult?.error && (
              <div className="test-result test-result--fail" style={{ marginTop: '0.3rem' }}>
                <div className="test-result__detail">{crtResult.error}</div>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
