import { useState } from 'react';
import { secureAND, secureXOR, secureNOT, truthTableTest } from '../crypto/secureGates.js';

/**
 * SecureGatesPanel — PA#19 Interactive Demo
 * "Secure AND Step-by-Step"
 */
export default function SecureGatesPanel() {
  const [subTab, setSubTab] = useState('and'); // and | xor | truthtable
  const [a, setA] = useState(1);
  const [b, setB] = useState(1);
  const [andResult, setAndResult] = useState(null);
  const [xorResult, setXorResult] = useState(null);
  const [notResult, setNotResult] = useState(null);
  const [ttResult, setTtResult] = useState(null);
  const [isRunning, setIsRunning] = useState(false);

  const runAND = () => {
    setIsRunning(true);
    setTimeout(() => {
      setAndResult(secureAND(a, b));
      setIsRunning(false);
    }, 50);
  };

  const runXOR = () => setXorResult(secureXOR(a, b));
  const runNOT = () => setNotResult(secureNOT(a));

  const runTruthTable = () => {
    setIsRunning(true);
    setTimeout(() => {
      setTtResult(truthTableTest(10));
      setIsRunning(false);
    }, 50);
  };

  const runAll4 = () => {
    setIsRunning(true);
    setTimeout(() => {
      const results = [];
      for (const [ai, bi] of [[0, 0], [0, 1], [1, 0], [1, 1]]) {
        results.push(secureAND(ai, bi));
      }
      setAndResult({ allFour: results });
      setIsRunning(false);
    }, 100);
  };

  const fmt = (v) => v && v.length > 16 ? v.slice(0, 8) + '...' : v;

  return (
    <section className="demo-panel" id="gates-panel">
      <div className="demo-panel__header" style={{ borderLeft: '3px solid #00cec9' }}>
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa" style={{ background: '#00cec9', color: '#2d3436' }}>PA#19</span>
          Secure AND Gate (via OT)
        </h2>
      </div>
      <div className="demo-panel__body">
        <div className="mode-tabs">
          <button className={`mode-tab ${subTab === 'and' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('and')}>🔗 AND/XOR/NOT</button>
          <button className={`mode-tab ${subTab === 'truthtable' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('truthtable')}>📊 Truth Table</button>
        </div>

        {/* AND / XOR / NOT */}
        {subTab === 'and' && (
          <div className="demo-steps">
            <div className="mall-comparison">
              <div className="mall-side mall-side--malleable">
                <h4 className="mall-side__title">👩 Alice</h4>
                <div className="mall-side__detail">
                  <div style={{ marginBottom: '0.2rem' }}>a =</div>
                  <div className="demo-controls-row">
                    <button className={`demo-btn ${a === 0 ? '' : 'demo-btn--secondary'}`}
                      onClick={() => { setA(0); setAndResult(null); }} style={a === 0 ? { border: '2px solid var(--green)' } : {}}>0</button>
                    <button className={`demo-btn ${a === 1 ? '' : 'demo-btn--secondary'}`}
                      onClick={() => { setA(1); setAndResult(null); }} style={a === 1 ? { border: '2px solid var(--green)' } : {}}>1</button>
                  </div>
                </div>
              </div>
              <div className="mall-side mall-side--secure">
                <h4 className="mall-side__title">👨 Bob</h4>
                <div className="mall-side__detail">
                  <div style={{ marginBottom: '0.2rem' }}>b =</div>
                  <div className="demo-controls-row">
                    <button className={`demo-btn ${b === 0 ? '' : 'demo-btn--secondary'}`}
                      onClick={() => { setB(0); setAndResult(null); }} style={b === 0 ? { border: '2px solid var(--green)' } : {}}>0</button>
                    <button className={`demo-btn ${b === 1 ? '' : 'demo-btn--secondary'}`}
                      onClick={() => { setB(1); setAndResult(null); }} style={b === 1 ? { border: '2px solid var(--green)' } : {}}>1</button>
                  </div>
                </div>
              </div>
            </div>

            <div className="demo-controls-row" style={{ marginTop: '0.3rem' }}>
              <button className="demo-btn" onClick={runAND} disabled={isRunning}>
                {isRunning ? '⏳...' : '🔗 Compute AND'}
              </button>
              <button className="demo-btn demo-btn--secondary" onClick={runXOR}>⊕ Compute XOR</button>
              <button className="demo-btn demo-btn--secondary" onClick={runNOT}>¬ NOT(a)</button>
              <button className="demo-btn demo-btn--secondary" onClick={runAll4} disabled={isRunning}>
                📋 Run all 4
              </button>
            </div>

            {/* Single AND result */}
            {andResult && !andResult.allFour && (
              <div style={{ marginTop: '0.5rem' }}>
                <div className="test-result test-result--pass">
                  <div className="test-result__header">
                    <span className="test-result__status">AND({andResult.a}, {andResult.b}) = {andResult.result}</span>
                    <span className="test-result__pvalue">{andResult.correct ? '✅ Correct' : '❌ Wrong'}</span>
                  </div>
                  <div className="test-result__detail">
                    {andResult.steps.map((s, i) => (
                      <div key={i} style={{ fontSize: '0.65rem' }}>
                        Step {s.step} [{s.actor}]: {s.action}
                      </div>
                    ))}
                  </div>
                </div>

                <div className="mall-comparison" style={{ marginTop: '0.3rem' }}>
                  <div className="mall-side mall-side--secure" style={{ flex: 1 }}>
                    <h4 className="mall-side__title">📜 Transcript</h4>
                    <div className="mall-side__detail" style={{ fontSize: '0.6rem' }}>
                      <div>pk₀.h: {fmt(andResult.transcript.pk0_h)}</div>
                      <div>pk₁.h: {fmt(andResult.transcript.pk1_h)}</div>
                      <div>C₀.c₁: {fmt(andResult.transcript.C0_c1)}</div>
                      <div>C₁.c₁: {fmt(andResult.transcript.C1_c1)}</div>
                    </div>
                  </div>
                  <div className="mall-side mall-side--malleable" style={{ flex: 1 }}>
                    <h4 className="mall-side__title">🔒 Privacy</h4>
                    <div className="mall-side__detail" style={{ fontSize: '0.6rem' }}>
                      <div><strong>Alice:</strong> {andResult.privacy.alice}</div>
                      <div><strong>Bob:</strong> {andResult.privacy.bob}</div>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* All 4 AND results */}
            {andResult?.allFour && (
              <div style={{ marginTop: '0.5rem' }}>
                <table className="birthday-table" style={{ width: '100%' }}>
                  <thead>
                    <tr><th>a</th><th>b</th><th>a ∧ b</th><th>Result</th><th>Status</th></tr>
                  </thead>
                  <tbody>
                    {andResult.allFour.map((r, i) => (
                      <tr key={i}>
                        <td>{r.a}</td>
                        <td>{r.b}</td>
                        <td>{r.expected}</td>
                        <td>{r.result}</td>
                        <td style={{ color: r.correct ? 'var(--green)' : 'var(--red)' }}>
                          {r.correct ? '✅' : '❌'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {/* XOR result */}
            {xorResult && (
              <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
                <div className="test-result__header">
                  <span className="test-result__status">XOR({xorResult.a}, {xorResult.b}) = {xorResult.result}</span>
                  <span className="test-result__pvalue">{xorResult.correct ? '✅' : '❌'} (r={xorResult.r})</span>
                </div>
                <div className="test-result__detail">
                  {xorResult.steps.map((s, i) => (
                    <div key={i} style={{ fontSize: '0.65rem' }}>
                      Step {s.step} [{s.actor}]: {s.action}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* NOT result */}
            {notResult && (
              <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
                <div className="test-result__header">
                  <span className="test-result__status">NOT({notResult.a}) = {notResult.result}</span>
                  <span className="test-result__pvalue">{notResult.correct ? '✅' : '❌'}</span>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Truth Table */}
        {subTab === 'truthtable' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Truth Table Test (10 trials × 4 combos)</h3>
            <p className="demo-comparison__note">
              Runs all 4 input combinations with 10 independent trials each.
              All must produce correct results for both AND and XOR.
            </p>
            <button className="demo-btn" onClick={runTruthTable} disabled={isRunning}>
              {isRunning ? '⏳ Running...' : '📊 Run Truth Table Test'}
            </button>

            {ttResult && (
              <div style={{ marginTop: '0.5rem' }}>
                <div className="mall-comparison">
                  <div className="mall-side mall-side--secure">
                    <h4 className="mall-side__title">AND Gate</h4>
                    <div className="mall-side__detail">
                      <table className="birthday-table" style={{ width: '100%' }}>
                        <thead><tr><th>a</th><th>b</th><th>Expected</th><th>Passed</th></tr></thead>
                        <tbody>
                          {ttResult.and.map((r, i) => (
                            <tr key={i}>
                              <td>{r.a}</td><td>{r.b}</td><td>{r.expected}</td>
                              <td style={{ color: r.passed === r.total ? 'var(--green)' : 'var(--red)' }}>
                                {r.passed}/{r.total}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                  <div className="mall-side mall-side--malleable">
                    <h4 className="mall-side__title">XOR Gate</h4>
                    <div className="mall-side__detail">
                      <table className="birthday-table" style={{ width: '100%' }}>
                        <thead><tr><th>a</th><th>b</th><th>Expected</th><th>Passed</th></tr></thead>
                        <tbody>
                          {ttResult.xor.map((r, i) => (
                            <tr key={i}>
                              <td>{r.a}</td><td>{r.b}</td><td>{r.expected}</td>
                              <td style={{ color: r.passed === r.total ? 'var(--green)' : 'var(--red)' }}>
                                {r.passed}/{r.total}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
                <div className={`dh-match ${ttResult.allPassed ? 'dh-match--yes' : 'dh-match--no'}`} style={{ marginTop: '0.3rem' }}>
                  {ttResult.note}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
