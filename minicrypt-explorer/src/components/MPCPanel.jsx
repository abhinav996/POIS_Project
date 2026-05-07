import { useState, useCallback } from 'react';
import {
  buildComparisonCircuit, buildEqualityCircuit, buildAdditionCircuit,
  secureEval, intToBitsMSB, intToBitsLSB, bitsToInt, bitsMSBToInt,
  getLineage,
} from '../crypto/mpc.js';

/**
 * MPCPanel — PA#20 Interactive Demo
 * "Millionaire's Problem Live" + Equality + Addition
 */
export default function MPCPanel() {
  const [subTab, setSubTab] = useState('millionaire');
  const [aliceVal, setAliceVal] = useState(7);
  const [bobVal, setBobVal] = useState(12);
  const [nBits, setNBits] = useState(4);
  const [result, setResult] = useState(null);
  const [isRunning, setIsRunning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [showTrace, setShowTrace] = useState(false);

  const maxVal = (1 << nBits) - 1;

  const runMillionaire = useCallback(() => {
    setIsRunning(true);
    setProgress(0);
    setResult(null);
    setTimeout(() => {
      const circuit = buildComparisonCircuit(nBits);
      const aBits = intToBitsMSB(Math.min(aliceVal, maxVal), nBits);
      const bBits = intToBitsMSB(Math.min(bobVal, maxVal), nBits);

      // Plain eval for verification
      const plainResult = circuit.evaluate(aBits, bBits);

      // Secure eval
      const secResult = secureEval(circuit, aBits, bBits, (done, total) => {
        setProgress(Math.round((done / total) * 100));
      });

      const aGtB = secResult.outputBits[0];
      const winner = aGtB === 1 ? 'Alice is richer!' : (aliceVal === bobVal ? 'Equal wealth!' : 'Bob is richer!');

      setResult({
        type: 'millionaire',
        winner,
        aGtB,
        plainMatch: plainResult[0] === secResult.outputBits[0],
        ...secResult,
        circuitStats: {
          andGates: circuit.countAND(),
          xorGates: circuit.countXOR(),
          notGates: circuit.countNOT(),
          totalGates: circuit.gates.length,
        },
      });
      setProgress(100);
      setIsRunning(false);
    }, 50);
  }, [aliceVal, bobVal, nBits, maxVal]);

  const runEquality = useCallback(() => {
    setIsRunning(true);
    setProgress(0);
    setResult(null);
    setTimeout(() => {
      const circuit = buildEqualityCircuit(nBits);
      const aBits = intToBitsMSB(Math.min(aliceVal, maxVal), nBits);
      const bBits = intToBitsMSB(Math.min(bobVal, maxVal), nBits);
      const plainResult = circuit.evaluate(aBits, bBits);
      const secResult = secureEval(circuit, aBits, bBits, (done, total) => {
        setProgress(Math.round((done / total) * 100));
      });
      const eq = secResult.outputBits[0];
      setResult({
        type: 'equality',
        equal: eq === 1,
        plainMatch: plainResult[0] === secResult.outputBits[0],
        ...secResult,
        circuitStats: {
          andGates: circuit.countAND(),
          xorGates: circuit.countXOR(),
          notGates: circuit.countNOT(),
          totalGates: circuit.gates.length,
        },
      });
      setProgress(100);
      setIsRunning(false);
    }, 50);
  }, [aliceVal, bobVal, nBits, maxVal]);

  const runAddition = useCallback(() => {
    setIsRunning(true);
    setProgress(0);
    setResult(null);
    setTimeout(() => {
      const circuit = buildAdditionCircuit(nBits);
      const aBits = intToBitsLSB(Math.min(aliceVal, maxVal), nBits);
      const bBits = intToBitsLSB(Math.min(bobVal, maxVal), nBits);
      const plainResult = circuit.evaluate(aBits, bBits);
      const secResult = secureEval(circuit, aBits, bBits, (done, total) => {
        setProgress(Math.round((done / total) * 100));
      });
      const sum = bitsToInt(secResult.outputBits);
      const expected = (Math.min(aliceVal, maxVal) + Math.min(bobVal, maxVal)) % (1 << nBits);
      setResult({
        type: 'addition',
        sum,
        expected,
        correct: sum === expected,
        plainMatch: bitsToInt(plainResult) === sum,
        ...secResult,
        circuitStats: {
          andGates: circuit.countAND(),
          xorGates: circuit.countXOR(),
          notGates: circuit.countNOT(),
          totalGates: circuit.gates.length,
        },
      });
      setProgress(100);
      setIsRunning(false);
    }, 50);
  }, [aliceVal, bobVal, nBits, maxVal]);

  const lineage = getLineage();

  return (
    <section className="demo-panel" id="mpc-panel">
      <div className="demo-panel__header" style={{ borderLeft: '3px solid #6c5ce7' }}>
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa" style={{ background: '#6c5ce7' }}>PA#20</span>
          Secure 2-Party Computation (MPC)
        </h2>
      </div>
      <div className="demo-panel__body">
        <div className="mode-tabs">
          <button className={`mode-tab ${subTab === 'millionaire' ? 'mode-tab--active' : ''}`} onClick={() => { setSubTab('millionaire'); setResult(null); }}>💰 Millionaire's</button>
          <button className={`mode-tab ${subTab === 'equality' ? 'mode-tab--active' : ''}`} onClick={() => { setSubTab('equality'); setResult(null); }}>🟰 Equality</button>
          <button className={`mode-tab ${subTab === 'addition' ? 'mode-tab--active' : ''}`} onClick={() => { setSubTab('addition'); setResult(null); }}>➕ Addition</button>
          <button className={`mode-tab ${subTab === 'lineage' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('lineage')}>🌳 Lineage</button>
        </div>

        {subTab !== 'lineage' && (
          <>
            {/* Input Panels */}
            <div className="mall-comparison">
              <div className="mall-side mall-side--malleable">
                <h4 className="mall-side__title">👩 Alice</h4>
                <div className="mall-side__detail">
                  <div style={{ marginBottom: '0.2rem' }}>
                    {subTab === 'millionaire' ? 'Wealth' : 'Value'}: <strong>{Math.min(aliceVal, maxVal)}</strong>
                    <span style={{ opacity: 0.5, fontSize: '0.6rem' }}> (hidden from Bob)</span>
                  </div>
                  <input type="range" min="0" max={maxVal} value={Math.min(aliceVal, maxVal)}
                    onChange={e => { setAliceVal(Number(e.target.value)); setResult(null); }}
                    style={{ width: '100%' }} />
                </div>
              </div>
              <div className="mall-side mall-side--secure">
                <h4 className="mall-side__title">👨 Bob</h4>
                <div className="mall-side__detail">
                  <div style={{ marginBottom: '0.2rem' }}>
                    {subTab === 'millionaire' ? 'Wealth' : 'Value'}: <strong>{Math.min(bobVal, maxVal)}</strong>
                    <span style={{ opacity: 0.5, fontSize: '0.6rem' }}> (hidden from Alice)</span>
                  </div>
                  <input type="range" min="0" max={maxVal} value={Math.min(bobVal, maxVal)}
                    onChange={e => { setBobVal(Number(e.target.value)); setResult(null); }}
                    style={{ width: '100%' }} />
                </div>
              </div>
            </div>

            <div className="demo-controls-row" style={{ marginTop: '0.3rem', alignItems: 'center' }}>
              <label className="control-label" style={{ marginRight: '0.3rem' }}>Bits: </label>
              <select value={nBits} onChange={e => { setNBits(Number(e.target.value)); setResult(null); }}
                style={{ background: 'var(--bg-card)', color: 'var(--text)', border: '1px solid var(--border)', borderRadius: '4px', padding: '0.2rem 0.4rem' }}>
                <option value={4}>4-bit (0–15)</option>
                <option value={8}>8-bit (0–255)</option>
              </select>

              {subTab === 'millionaire' && (
                <button className="demo-btn" onClick={runMillionaire} disabled={isRunning}>
                  {isRunning ? '⏳ Computing...' : '💰 Who is richer?'}
                </button>
              )}
              {subTab === 'equality' && (
                <button className="demo-btn" onClick={runEquality} disabled={isRunning}>
                  {isRunning ? '⏳ Computing...' : '🟰 Are they equal?'}
                </button>
              )}
              {subTab === 'addition' && (
                <button className="demo-btn" onClick={runAddition} disabled={isRunning}>
                  {isRunning ? '⏳ Computing...' : '➕ Compute sum'}
                </button>
              )}
            </div>

            {/* Progress Bar */}
            {isRunning && (
              <div style={{ marginTop: '0.3rem', background: 'var(--bg-card)', borderRadius: '4px', overflow: 'hidden', height: '6px' }}>
                <div style={{ width: `${progress}%`, height: '100%', background: 'var(--blue)', transition: 'width 0.1s' }} />
              </div>
            )}

            {/* Results */}
            {result && (
              <div style={{ marginTop: '0.5rem' }}>
                {/* Main Result */}
                <div className={`test-result ${result.plainMatch ? 'test-result--pass' : 'test-result--fail'}`}>
                  <div className="test-result__header">
                    <span className="test-result__status">
                      {result.type === 'millionaire' && result.winner}
                      {result.type === 'equality' && (result.equal ? '✅ Values are EQUAL' : '❌ Values are NOT equal')}
                      {result.type === 'addition' && `Sum = ${result.sum} (mod ${1 << nBits})`}
                    </span>
                    <span className="test-result__pvalue">
                      {result.plainMatch ? '✅ Matches plain eval' : '❌ Mismatch'}
                    </span>
                  </div>
                  <div className="test-result__detail">
                    <div>OT calls: <strong>{result.otCalls}</strong> | Time: <strong>{result.timeMs.toFixed(0)} ms</strong></div>
                    <div style={{ fontSize: '0.65rem' }}>
                      Gates: {result.circuitStats.andGates} AND + {result.circuitStats.xorGates} XOR + {result.circuitStats.notGates} NOT = {result.circuitStats.totalGates} total
                    </div>
                    {result.type === 'addition' && (
                      <div>Expected: ({Math.min(aliceVal, maxVal)} + {Math.min(bobVal, maxVal)}) mod {1 << nBits} = {result.expected}
                        {result.correct ? ' ✅' : ' ❌'}
                      </div>
                    )}
                  </div>
                </div>

                {/* Privacy */}
                <div className="mall-comparison" style={{ marginTop: '0.3rem' }}>
                  <div className="mall-side mall-side--secure" style={{ flex: 1 }}>
                    <h4 className="mall-side__title">🔒 Privacy</h4>
                    <div className="mall-side__detail" style={{ fontSize: '0.65rem' }}>
                      <div><strong>Alice learns:</strong> Only the output. Not Bob's value ({Math.min(bobVal, maxVal)}).</div>
                      <div><strong>Bob learns:</strong> Only the output. Not Alice's value ({Math.min(aliceVal, maxVal)}).</div>
                      <div style={{ fontStyle: 'italic', marginTop: '0.2rem' }}>
                        Each AND gate uses OT where neither party sees the other's wire value.
                        XOR/NOT are free and use only randomized shares.
                      </div>
                    </div>
                  </div>
                </div>

                {/* Circuit Trace (expandable) */}
                <div style={{ marginTop: '0.3rem' }}>
                  <button className="demo-btn demo-btn--secondary" onClick={() => setShowTrace(!showTrace)}>
                    {showTrace ? '▼' : '▶'} Circuit Trace ({result.gateLog.length} gates)
                  </button>
                  {showTrace && (
                    <div className="test-result test-result--pass" style={{ marginTop: '0.2rem', maxHeight: '200px', overflowY: 'auto' }}>
                      <div className="test-result__detail">
                        {result.gateLog.map((g, i) => (
                          <div key={i} style={{ fontSize: '0.6rem', fontFamily: 'var(--font-mono)' }}>
                            Gate {g.idx} ({g.type}): {g.input} → {g.output}
                            {g.ot > 0 && <span style={{ color: 'var(--orange)', marginLeft: '0.5rem' }}>[1 OT]</span>}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}
          </>
        )}

        {/* Lineage Tab */}
        {subTab === 'lineage' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Full Dependency Chain (Task 5)</h3>
            <p className="demo-comparison__note">
              Every gate evaluation traces back through the full cryptographic stack.
              No library substitutions at any layer.
            </p>
            <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
              <div className="test-result__detail">
                <pre style={{ fontFamily: 'var(--font-mono)', fontSize: '0.65rem', lineHeight: '1.4', margin: 0, whiteSpace: 'pre-wrap' }}>
{lineage.join('\n')}
                </pre>
              </div>
            </div>
            <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
              <div className="test-result__header"><span className="test-result__status">Full Stack</span></div>
              <div className="test-result__detail">
                <pre style={{ fontFamily: 'var(--font-mono)', fontSize: '0.65rem', lineHeight: '1.4', margin: 0, whiteSpace: 'pre-wrap' }}>
{`OWF (PA#1)
  └── PRG → PRF (PA#2) → PRP (AES)
        └── PKC: ElGamal (PA#16)
              └── OT (PA#18 — Bellare-Micali)
                    └── Secure AND (PA#19)
                          └── All 2-Party MPC (PA#20)
                                ├── Millionaire's Problem
                                ├── Equality Test
                                └── Secure Addition`}
                </pre>
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
