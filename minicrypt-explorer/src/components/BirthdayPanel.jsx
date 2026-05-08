import { useState, useCallback } from 'react';
import { toyHash, naiveBirthdayAttack, floydBirthdayAttack, attackToyHashes, attackDLPHash, birthdayCurve, hashSecurityContext } from '../crypto/birthday.js';

/**
 * BirthdayPanel — PA#9 Interactive Demo
 * "Live Birthday Attack" — n slider, live attack, collision display, curve overlay.
 */
export default function BirthdayPanel() {
  const [subTab, setSubTab] = useState('attack'); // attack | curve | toyhash | context
  const [nBits, setNBits] = useState(12);
  const [isRunning, setIsRunning] = useState(false);
  const [liveCount, setLiveCount] = useState(0);
  const [attackResult, setAttackResult] = useState(null);
  const [toyResults, setToyResults] = useState(null);
  const [dlpResult, setDlpResult] = useState(null);
  const [curveData, setCurveData] = useState(null);
  const [method, setMethod] = useState('naive'); // naive | floyd

  const expected = Math.round(Math.pow(2, nBits / 2));

  const runAttack = useCallback(() => {
    setIsRunning(true);
    setAttackResult(null);
    setLiveCount(0);
    setTimeout(() => {
      const hashFn = (input) => toyHash(input, nBits);
      let result;
      const onProgress = (count) => setLiveCount(count);
      if (method === 'naive') {
        result = naiveBirthdayAttack(hashFn, expected * 10, onProgress);
      } else {
        result = floydBirthdayAttack(hashFn, 'seed_0');
      }
      result.ratio = result.found ? (result.evaluations / expected).toFixed(2) : '—';
      setLiveCount(result.evaluations);
      setAttackResult(result);
      setIsRunning(false);
    }, 50);
  }, [nBits, method, expected]);

  const runToyBenchmark = () => {
    setIsRunning(true);
    setTimeout(() => {
      setToyResults(attackToyHashes([8, 10, 12, 14, 16]));
      setIsRunning(false);
    }, 50);
  };

  const runDLPAttack = () => {
    setIsRunning(true);
    setTimeout(() => {
      setDlpResult(attackDLPHash(16));
      setIsRunning(false);
    }, 50);
  };

  const runCurve = () => {
    setIsRunning(true);
    setTimeout(() => {
      setCurveData(birthdayCurve(nBits, 100));
      setIsRunning(false);
    }, 50);
  };

  const secCtx = hashSecurityContext();

  return (
    <section className="demo-panel" id="birthday-panel">
      <div className="demo-panel__header demo-panel__header--pa1">
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa">PA#9</span>
          Birthday Attack — Collision Finding
        </h2>
      </div>
      <div className="demo-panel__body">
        <div className="mode-tabs">
          <button className={`mode-tab ${subTab === 'attack' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('attack')}>🎂 Live Attack</button>
          <button className={`mode-tab ${subTab === 'curve' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('curve')}>📈 Birthday Curve</button>
          <button className={`mode-tab ${subTab === 'toyhash' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('toyhash')}>🧪 Toy Hash</button>
          <button className={`mode-tab ${subTab === 'context' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('context')}>🔬 MD5 / SHA-1</button>
        </div>

        {/* Live Attack */}
        {subTab === 'attack' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Live Birthday Attack</h3>
            <div className="control-group">
              <label className="control-label">Output bits (n):</label>
              <div className="birthday-slider-row">
                <input type="range" min="8" max="16" step="2" value={nBits}
                  onChange={e => setNBits(parseInt(e.target.value))} className="birthday-slider" />
                <span className="birthday-slider__value">{nBits} bits</span>
                <span className="birthday-slider__expected">Expected: 2^{nBits / 2} = {expected}</span>
              </div>
            </div>

            <div className="mode-tabs" style={{ marginBottom: '0.5rem' }}>
              <button className={`mode-tab ${method === 'naive' ? 'mode-tab--active' : ''}`} onClick={() => setMethod('naive')}>Naive (Hashtable)</button>
              <button className={`mode-tab ${method === 'floyd' ? 'mode-tab--active' : ''}`} onClick={() => setMethod('floyd')}>Floyd (O(1) space)</button>
            </div>

            <div className="demo-controls-row">
              <button className="demo-btn" onClick={runAttack} disabled={isRunning}>
                {isRunning ? '⏳ Running...' : '🎂 Run Attack'}
              </button>
              <button className="demo-btn demo-btn--secondary" onClick={runDLPAttack} disabled={isRunning}>
                🔐 Attack DLP Hash (n=16)
              </button>
            </div>

            {/* Live Counter */}
            {(isRunning || liveCount > 0) && (
              <div className="demo-step-mini" style={{ marginTop: '0.3rem' }}>
                <span className="demo-step-mini__label">📊 Hashes computed</span>
                <code className="demo-step-mini__hex" style={{ color: isRunning ? 'var(--gold)' : 'var(--green)' }}>
                  {liveCount} {isRunning ? '(computing...)' : ''}
                </code>
              </div>
            )}

            {/* Single attack result */}
            {attackResult && attackResult.found && (
              <div className="test-result test-result--pass">
                <div className="test-result__header">
                  <span className="test-result__status">💥 COLLISION FOUND</span>
                  <span className="test-result__pvalue">{attackResult.evaluations} evals (ratio: {attackResult.ratio}×)</span>
                </div>
                <div className="test-result__detail">
                  <div>Input 1: <code>{attackResult.input1?.slice(0, 50)}</code></div>
                  <div>Input 2: <code>{attackResult.input2?.slice(0, 50)}</code></div>
                  <div>Hash: <code>{attackResult.hash}</code></div>
                  <div>Method: {method === 'naive' ? 'Naive (Hashtable)' : 'Floyd (O(1) space)'}</div>
                </div>
              </div>
            )}


            {/* DLP attack result */}
            {dlpResult && dlpResult.found && (
              <div className="test-result test-result--pass" style={{ marginTop: '0.5rem' }}>
                <div className="test-result__header">
                  <span className="test-result__status">🔐 DLP Hash Collision</span>
                  <span className="test-result__pvalue">{dlpResult.evaluations} evals (ratio: {dlpResult.ratio}×)</span>
                </div>
                <div className="test-result__detail">
                  <div>Input 1: <code>{dlpResult.input1?.slice(0, 50)}</code></div>
                  <div>Input 2: <code>{dlpResult.input2?.slice(0, 50)}</code></div>
                  <div>Hash: <code>{dlpResult.hash}</code></div>
                  <div style={{ fontStyle: 'italic' }}>{dlpResult.message}</div>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Birthday Curve */}
        {subTab === 'curve' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Empirical Birthday Curve (n={nBits})</h3>
            <div className="control-group">
              <label className="control-label">Output bits (n):</label>
              <div className="birthday-slider-row">
                <input type="range" min="8" max="14" step="2" value={nBits}
                  onChange={e => setNBits(parseInt(e.target.value))} className="birthday-slider" />
                <span className="birthday-slider__value">{nBits} bits</span>
              </div>
            </div>
            <button className="demo-btn" onClick={runCurve} disabled={isRunning}>
              {isRunning ? '⏳ Running 100 trials...' : '📈 Generate Curve (100 trials)'}
            </button>

            {curveData && (
              <div className="birthday-curve-display">
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">Expected</span>
                  <code className="demo-step-mini__hex">2^{nBits / 2} = {curveData.expected}</code>
                </div>
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">Median</span>
                  <code className="demo-step-mini__hex">{curveData.median} (ratio: {(curveData.median / curveData.expected).toFixed(2)}×)</code>
                </div>
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">Mean</span>
                  <code className="demo-step-mini__hex">{curveData.mean} (ratio: {(curveData.mean / curveData.expected).toFixed(2)}×)</code>
                </div>

                {/* ASCII bar chart */}
                <div className="birthday-chart">
                  <div className="birthday-chart__title">P(collision by k hashes) — Empirical vs Theoretical</div>
                  {curveData.empiricalCDF.map((pt, i) => {
                    const theory = curveData.theoreticalCurve[i];
                    return (
                      <div key={i} className="birthday-chart__row">
                        <span className="birthday-chart__k">{pt.k}</span>
                        <div className="birthday-chart__bars">
                          <div className="birthday-chart__bar birthday-chart__bar--emp" style={{ width: `${pt.empiricalP * 100}%` }} />
                          <div className="birthday-chart__bar birthday-chart__bar--theory" style={{ width: `${(theory?.theoreticalP || 0) * 100}%` }} />
                        </div>
                        <span className="birthday-chart__pct">{(pt.empiricalP * 100).toFixed(0)}%</span>
                      </div>
                    );
                  })}
                  {/* Vertical marker at 2^(n/2) */}
                  <div className="birthday-chart__row" style={{ borderTop: '2px dashed var(--gold)', position: 'relative' }}>
                    <span className="birthday-chart__k" style={{ color: 'var(--gold)', fontWeight: 700 }}>▼ {curveData.expected}</span>
                    <div className="birthday-chart__bars" style={{ justifyContent: 'center' }}>
                      <span style={{ fontSize: '0.6rem', color: 'var(--gold)' }}>Expected collision point: 2^({nBits}/2) = {curveData.expected}</span>
                    </div>
                    <span className="birthday-chart__pct" style={{ color: 'var(--gold)' }}>~50%</span>
                  </div>
                  <div className="birthday-chart__legend">
                    <span className="birthday-chart__legend-emp">■ Empirical</span>
                    <span className="birthday-chart__legend-theory">■ Theoretical 1-e^(-k²/2^n)</span>
                    <span style={{ color: 'var(--gold)', fontSize: '0.65rem' }}>▼ Expected 2^(n/2)</span>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Toy Hash Tab */}
        {subTab === 'toyhash' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Attack Your Own Toy Hash (n = 8, 10, 12, 14, 16)</h3>
            <p className="demo-comparison__note" style={{ marginBottom: '0.5rem' }}>
              Run both Naive and Floyd attacks on deliberately weak hash functions. Compare empirical evaluations with 2^(n/2).
            </p>
            <button className="demo-btn" onClick={runToyBenchmark} disabled={isRunning}>
              {isRunning ? '⏳ Running...' : '🧪 Run Multi-n Benchmark'}
            </button>

            {toyResults && (
              <div style={{ marginTop: '0.75rem' }}>
                <table className="birthday-table">
                  <thead>
                    <tr><th>n (bits)</th><th>2^(n/2)</th><th>Naive evals</th><th>Ratio</th><th>Floyd evals</th><th>Ratio</th></tr>
                  </thead>
                  <tbody>
                    {toyResults.map(r => (
                      <tr key={r.n}>
                        <td>{r.n}</td>
                        <td>{r.expected}</td>
                        <td>{r.naive.evaluations}</td>
                        <td className={parseFloat(r.naive.ratio) < 3 ? 'birthday-table__good' : ''}>{r.naive.ratio}×</td>
                        <td>{r.floyd.evaluations}</td>
                        <td className={parseFloat(r.floyd.ratio) < 10 ? 'birthday-table__good' : ''}>{r.floyd.ratio}×</td>
                      </tr>
                    ))}
                  </tbody>
                </table>

                {/* Visual bar comparison */}
                <div style={{ marginTop: '0.5rem' }}>
                  <h4 className="demo-steps__title">Evaluations vs 2^(n/2) — Visual</h4>
                  {toyResults.map(r => (
                    <div key={r.n} style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', marginBottom: '0.25rem', fontSize: '0.7rem' }}>
                      <span style={{ width: '3rem', textAlign: 'right', fontWeight: 600 }}>n={r.n}</span>
                      <div style={{ flex: 1, display: 'flex', height: '14px', background: 'rgba(255,255,255,0.05)', borderRadius: '3px', overflow: 'hidden', position: 'relative' }}>
                        <div style={{ width: `${Math.min(100, (r.naive.evaluations / (r.expected * 3)) * 100)}%`, background: 'var(--green)', height: '100%' }} />
                        <div style={{ position: 'absolute', left: `${Math.min(100, (r.expected / (r.expected * 3)) * 100)}%`, top: 0, bottom: 0, width: '2px', background: 'var(--gold)' }} />
                      </div>
                      <span style={{ width: '5rem', fontSize: '0.6rem' }}>{r.naive.evaluations}/{r.expected}</span>
                    </div>
                  ))}
                  <div style={{ fontSize: '0.6rem', color: 'var(--text-muted)', marginTop: '0.2rem' }}>
                    <span style={{ color: 'var(--green)' }}>■</span> Empirical &nbsp;
                    <span style={{ color: 'var(--gold)' }}>|</span> Expected 2^(n/2)
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {/* MD5 / SHA-1 Context */}
        {subTab === 'context' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Real-World Hash Security Context</h3>
            <div className="signed-list__scroll" style={{ maxHeight: '250px' }}>
              {secCtx.map(h => (
                <div key={h.hash} className={`test-result ${h.status === 'SECURE' ? 'test-result--pass' : 'test-result--fail'}`}>
                  <div className="test-result__header">
                    <span className={`test-result__status ${h.status === 'SECURE' ? '' : 'test-result__status--fail'}`}>
                      {h.hash} — {h.status}
                    </span>
                    <span className="test-result__pvalue">Collision: {h.collisionCost} ops</span>
                  </div>
                  <div className="test-result__detail">
                    <div>Output: {h.outputBits} bits → birthday bound: {h.collisionCost}</div>
                    <div style={{ fontStyle: 'italic' }}>{h.note}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
