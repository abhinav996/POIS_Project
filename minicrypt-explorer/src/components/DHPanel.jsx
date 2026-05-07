import { useState, useCallback } from 'react';
import { dhFullExchange, dhMITMAttack, cdhHardnessDemo, DLP_P, DLP_G, DLP_Q } from '../crypto/dh.js';

/**
 * DHPanel — PA#11 Interactive Demo
 * "Live Diffie-Hellman Exchange"
 * Alice (left) | Bob (right) | Eve toggle | CDH demo
 */
export default function DHPanel() {
  const [subTab, setSubTab] = useState('exchange'); // exchange | cdh
  const [aliceA, setAliceA] = useState('');
  const [bobB, setBobB] = useState('');
  const [exchangeResult, setExchangeResult] = useState(null);
  const [eveEnabled, setEveEnabled] = useState(false);
  const [mitmResult, setMitmResult] = useState(null);
  const [cdhResult, setCdhResult] = useState(null);
  const [isRunning, setIsRunning] = useState(false);

  const runExchange = useCallback(() => {
    const a = aliceA.trim() ? BigInt('0x' + aliceA.replace(/[^0-9a-fA-F]/g, '')) : undefined;
    const b = bobB.trim() ? BigInt('0x' + bobB.replace(/[^0-9a-fA-F]/g, '')) : undefined;

    if (eveEnabled) {
      setMitmResult(dhMITMAttack(a, b));
      setExchangeResult(null);
    } else {
      setExchangeResult(dhFullExchange(a, b));
      setMitmResult(null);
    }
  }, [aliceA, bobB, eveEnabled]);

  const runCDH = () => {
    setIsRunning(true);
    setTimeout(() => {
      setCdhResult(cdhHardnessDemo());
      setIsRunning(false);
    }, 50);
  };

  const fmt = (v) => typeof v === 'bigint' ? v.toString(16) : String(v);

  return (
    <section className="demo-panel" id="dh-panel">
      <div className="demo-panel__header demo-panel__header--pa3">
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa demo-panel__badge-pa--3">PA#11</span>
          Diffie-Hellman Key Exchange
        </h2>
      </div>
      <div className="demo-panel__body">
        <div className="demo-step-mini">
          <span className="demo-step-mini__label">Group</span>
          <code className="demo-step-mini__hex">p = {DLP_P.toString(16)}, g = {DLP_G.toString()}, q = {DLP_Q.toString(16)}</code>
        </div>

        <div className="mode-tabs">
          <button className={`mode-tab ${subTab === 'exchange' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('exchange')}>🔑 Key Exchange</button>
          <button className={`mode-tab ${subTab === 'cdh' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('cdh')}>🔬 CDH Hardness</button>
        </div>

        {subTab === 'exchange' && (
          <div className="demo-steps">
            <div className="mall-comparison">
              {/* Alice */}
              <div className="mall-side mall-side--secure">
                <h4 className="mall-side__title">🔵 Alice</h4>
                <div className="control-group">
                  <label className="control-label">Private a (hex, or blank for random):</label>
                  <input className="control-input" value={aliceA} onChange={e => setAliceA(e.target.value)} placeholder="random" />
                </div>
              </div>

              {/* Bob */}
              <div className="mall-side mall-side--secure">
                <h4 className="mall-side__title">🟠 Bob</h4>
                <div className="control-group">
                  <label className="control-label">Private b (hex, or blank for random):</label>
                  <input className="control-input" value={bobB} onChange={e => setBobB(e.target.value)} placeholder="random" />
                </div>
              </div>
            </div>

            <div className="demo-controls-row">
              <label className="dh-eve-toggle">
                <input type="checkbox" checked={eveEnabled} onChange={e => setEveEnabled(e.target.checked)} />
                <span className="dh-eve-toggle__label">🕵️ Enable Eve (MITM)</span>
              </label>
              <button className="demo-btn" onClick={runExchange}>
                🔄 {eveEnabled ? 'Run MITM Attack' : 'Exchange Keys'}
              </button>
            </div>

            {/* Normal Exchange */}
            {exchangeResult && !eveEnabled && (
              <div className="dh-result">
                <div className="mall-comparison">
                  <div className="mall-side mall-side--secure">
                    <h4 className="mall-side__title">🔵 Alice</h4>
                    <div className="dh-result__row">
                      <span>a (private):</span><code>{fmt(exchangeResult.alice.a)}</code>
                    </div>
                    <div className="dh-result__row">
                      <span>A = g^a mod p:</span><code>{fmt(exchangeResult.alice.A)}</code>
                    </div>
                    <div className="dh-result__row dh-result__row--key">
                      <span>K = B^a:</span><code>{fmt(exchangeResult.K_alice)}</code>
                    </div>
                  </div>
                  <div className="mall-side mall-side--secure">
                    <h4 className="mall-side__title">🟠 Bob</h4>
                    <div className="dh-result__row">
                      <span>b (private):</span><code>{fmt(exchangeResult.bob.b)}</code>
                    </div>
                    <div className="dh-result__row">
                      <span>B = g^b mod p:</span><code>{fmt(exchangeResult.bob.B)}</code>
                    </div>
                    <div className="dh-result__row dh-result__row--key">
                      <span>K = A^b:</span><code>{fmt(exchangeResult.K_bob)}</code>
                    </div>
                  </div>
                </div>
                <div className={`dh-match ${exchangeResult.match ? 'dh-match--yes' : 'dh-match--no'}`}>
                  {exchangeResult.match ? '✅ K_Alice = K_Bob — Shared secret established!' : '❌ Mismatch — error!'}
                </div>
              </div>
            )}

            {/* MITM Attack */}
            {mitmResult && eveEnabled && (
              <div className="dh-result">
                <div className="dh-mitm-grid">
                  <div className="mall-side mall-side--secure">
                    <h4 className="mall-side__title">🔵 Alice (thinks she talks to Bob)</h4>
                    <div className="dh-result__row"><span>a:</span><code>{fmt(mitmResult.alice.a)}</code></div>
                    <div className="dh-result__row"><span>A:</span><code>{fmt(mitmResult.alice.A)}</code></div>
                    <div className="dh-result__row dh-result__row--key"><span>K:</span><code>{fmt(mitmResult.alice.K)}</code></div>
                  </div>

                  <div className="mall-side mall-side--malleable">
                    <h4 className="mall-side__title">🕵️ Eve (MITM)</h4>
                    <div className="dh-result__row"><span>e:</span><code>{fmt(mitmResult.eve.e)}</code></div>
                    <div className="dh-result__row"><span>E:</span><code>{fmt(mitmResult.eve.E)}</code></div>
                    <div className="dh-result__row dh-result__row--key">
                      <span>K with Alice:</span><code>{fmt(mitmResult.eve.K_with_alice)}</code>
                    </div>
                    <div className="dh-result__row dh-result__row--key">
                      <span>K with Bob:</span><code>{fmt(mitmResult.eve.K_with_bob)}</code>
                    </div>
                  </div>

                  <div className="mall-side mall-side--secure">
                    <h4 className="mall-side__title">🟠 Bob (thinks he talks to Alice)</h4>
                    <div className="dh-result__row"><span>b:</span><code>{fmt(mitmResult.bob.b)}</code></div>
                    <div className="dh-result__row"><span>B:</span><code>{fmt(mitmResult.bob.B)}</code></div>
                    <div className="dh-result__row dh-result__row--key"><span>K:</span><code>{fmt(mitmResult.bob.K)}</code></div>
                  </div>
                </div>

                <div className="dh-match dh-match--no">
                  ⚠️ Alice ≠ Bob ({mitmResult.aliceMatchesBob ? 'MATCH' : 'MISMATCH'}) — Eve holds separate keys with each party!
                </div>
                <div className="dh-match dh-match--yes" style={{ marginTop: '0.3rem' }}>
                  🕵️ Eve↔Alice: {mitmResult.aliceMatchesEve ? '✓ Match' : '✗'} | Eve↔Bob: {mitmResult.bobMatchesEve ? '✓ Match' : '✗'}
                </div>
              </div>
            )}
          </div>
        )}

        {/* CDH Hardness */}
        {subTab === 'cdh' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">CDH Hardness Demonstration</h3>
            <p className="demo-comparison__note" style={{ marginBottom: '0.5rem' }}>
              Given g^a and g^b (public), compute g^(ab) WITHOUT knowing a or b.
            </p>
            <button className="demo-btn" onClick={runCDH} disabled={isRunning}>
              {isRunning ? '⏳ Brute-forcing...' : '🔬 Run CDH Demo'}
            </button>

            {cdhResult && (
              <div className="demo-steps" style={{ marginTop: '0.5rem' }}>
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">g^a</span>
                  <code className="demo-step-mini__hex">{cdhResult.gA}</code>
                </div>
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">g^b</span>
                  <code className="demo-step-mini__hex">{cdhResult.gB}</code>
                </div>
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">Target g^(ab)</span>
                  <code className="demo-step-mini__hex">{cdhResult.target}</code>
                </div>

                <div className="mall-comparison">
                  <div className="mall-side mall-side--secure">
                    <h4 className="mall-side__title">✅ Trivial (knowing a)</h4>
                    <div className="dh-result__row"><span>K = (g^b)^a:</span><code>{cdhResult.trivial.K}</code></div>
                    <div className="dh-result__row"><span>Time:</span><code>{cdhResult.trivial.timeMs} ms</code></div>
                  </div>
                  <div className="mall-side mall-side--malleable">
                    <h4 className="mall-side__title">⚠️ Brute Force (without a)</h4>
                    <div className="dh-result__row"><span>Found:</span><code>{cdhResult.bruteForce.found ? 'Yes' : 'No'}</code></div>
                    <div className="dh-result__row"><span>Time:</span><code>{cdhResult.bruteForce.timeMs} ms</code></div>
                    <div className="dh-result__row"><span>Searched:</span><code>{cdhResult.bruteForce.maxSearch.toLocaleString()}</code></div>
                  </div>
                </div>
                <div className="dh-match dh-match--yes">
                  Speedup: brute force is {cdhResult.speedup} slower than trivial computation.
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
