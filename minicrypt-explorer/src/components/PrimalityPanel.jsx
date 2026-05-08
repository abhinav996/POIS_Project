import { useState } from 'react';
import {
  millerRabinVerbose, genPrimeWithStats, carmichaelDemoFull, benchPrimeGen,
} from '../crypto/primality.js';

/**
 * PrimalityPanel — PA#13 Interactive Demo
 * "Primality Tester"
 * - Number input, rounds slider, witness trace
 * - Pre-loaded examples (561, known prime, composite)
 * - Carmichael demo, performance benchmark
 */
export default function PrimalityPanel() {
  const [subTab, setSubTab] = useState('test'); // test | carmichael | benchmark
  const [numInput, setNumInput] = useState('561');
  const [rounds, setRounds] = useState(10);
  const [testResult, setTestResult] = useState(null);
  const [isRunning, setIsRunning] = useState(false);
  const [carmResult, setCarmResult] = useState(null);
  const [genBits, setGenBits] = useState(32);
  const [genResult, setGenResult] = useState(null);
  const [benchBits, setBenchBits] = useState(32);
  const [benchResult, setBenchResult] = useState(null);

  const runTest = () => {
    try {
      const n = BigInt(numInput);
      const start = performance.now();
      const result = millerRabinVerbose(n, rounds);
      const elapsed = performance.now() - start;
      setTestResult({ ...result, timeMs: elapsed.toFixed(2), n: numInput });
    } catch {
      setTestResult({ result: 'INVALID INPUT', rounds: [], n: numInput });
    }
  };

  const loadExample = (val) => { setNumInput(val); setTestResult(null); };

  const runCarmichael = () => setCarmResult(carmichaelDemoFull());

  const runGenPrime = () => {
    setIsRunning(true);
    setTimeout(() => {
      setGenResult(genPrimeWithStats(genBits));
      setIsRunning(false);
    }, 50);
  };

  const runBenchmark = () => {
    setIsRunning(true);
    setTimeout(() => {
      setBenchResult(benchPrimeGen(benchBits, 5));
      setIsRunning(false);
    }, 50);
  };

  return (
    <section className="demo-panel" id="primality-panel">
      <div className="demo-panel__header demo-panel__header--pa5">
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa demo-panel__badge-pa--5">PA#13</span>
          Miller-Rabin Primality Testing
        </h2>
      </div>
      <div className="demo-panel__body">
        <div className="mode-tabs">
          <button className={`mode-tab ${subTab === 'test' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('test')}>🔬 Test & Generate</button>
          <button className={`mode-tab ${subTab === 'carmichael' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('carmichael')}>🃏 Carmichael</button>
          <button className={`mode-tab ${subTab === 'benchmark' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('benchmark')}>📊 Benchmark</button>
        </div>

        {/* Test & Generate */}
        {subTab === 'test' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Primality Test</h3>

            <div className="control-group">
              <label className="control-label">Number to test:</label>
              <input className="control-input" value={numInput} onChange={e => setNumInput(e.target.value)} />
            </div>

            <div className="demo-controls-row" style={{ gap: '0.3rem', flexWrap: 'wrap' }}>
              <button className="demo-btn demo-btn--secondary" onClick={() => loadExample('561')}>561 (Carmichael)</button>
              <button className="demo-btn demo-btn--secondary" onClick={() => loadExample('104729')}>104729 (Prime)</button>
              <button className="demo-btn demo-btn--secondary" onClick={() => loadExample('1000003')}>1000003 (Prime)</button>
              <button className="demo-btn demo-btn--secondary" onClick={() => loadExample('1000004')}>1000004 (Composite)</button>
            </div>

            <div className="control-group" style={{ marginTop: '0.5rem' }}>
              <label className="control-label">Rounds (k = 1–40):</label>
              <div className="birthday-slider-row">
                <input type="range" min="1" max="40" value={rounds}
                  onChange={e => setRounds(parseInt(e.target.value))} className="birthday-slider" />
                <span className="birthday-slider__value">k = {rounds} (error ≤ 4<sup>-{rounds}</sup>)</span>
              </div>
            </div>

            <button className="demo-btn" onClick={runTest}>🔬 Run Miller-Rabin Test</button>

            {testResult && (
              <div className={`test-result ${testResult.result === 'PROBABLY_PRIME' ? 'test-result--pass' : 'test-result--fail'}`} style={{ marginTop: '0.5rem' }}>
                <div className="test-result__header">
                  <span className={`test-result__status ${testResult.result === 'PROBABLY_PRIME' ? '' : 'test-result__status--fail'}`}>
                    {testResult.result}
                  </span>
                  <span className="test-result__pvalue">n = {testResult.n} | {testResult.timeMs} ms</span>
                </div>
                {testResult.s && (
                  <div className="test-result__detail">
                    <div>n-1 = 2<sup>{testResult.s}</sup> · {testResult.d}</div>
                  </div>
                )}
                {testResult.rounds && testResult.rounds.length > 0 && (
                  <div className="witness-trace">
                    <h4 style={{ fontSize: '0.7rem', color: 'var(--gold)', margin: '0.3rem 0' }}>Witness Trace:</h4>
                    <div className="witness-trace__list">
                      {testResult.rounds.map((r, i) => (
                        <div key={i} className={`witness-trace__item ${r.verdict.includes('COMPOSITE') ? 'witness-trace__item--fail' : ''}`}>
                          <span className="witness-trace__round">Round {i + 1}:</span>
                          <span className="witness-trace__base">a = {r.a.length > 12 ? r.a.slice(0, 8) + '...' : r.a}</span>
                          <span className="witness-trace__verdict">{r.verdict}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            <div style={{ marginTop: '0.75rem' }}>
              <h3 className="demo-steps__title">Prime Generation</h3>
              <div className="control-group">
                <label className="control-label">Bit length:</label>
                <div className="birthday-slider-row">
                  <input type="range" min="16" max="2048" step="16" value={genBits}
                    onChange={e => setGenBits(parseInt(e.target.value))} className="birthday-slider" />
                  <span className="birthday-slider__value">{genBits} bits</span>
                </div>
              </div>
              <button className="demo-btn" onClick={runGenPrime} disabled={isRunning}>
                {isRunning ? '⏳ Searching...' : '🎲 Generate Prime'}
              </button>

              {genResult && (
                <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
                  <div className="test-result__header">
                    <span className="test-result__status">{genResult.bits}-bit Prime</span>
                    <span className="test-result__pvalue">{genResult.verified ? '✅ Verified (100 rounds)' : '❌ Verification failed'}</span>
                  </div>
                  <div className="test-result__detail">
                    <div>Prime: <code>{genResult.prime.length > 40 ? genResult.prime.slice(0, 30) + '...' : genResult.prime}</code></div>
                    <div>Candidates tested: {genResult.candidates} (theoretical: ~{genResult.theoretical})</div>
                    <div>Time: {genResult.genTimeMs} ms</div>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* Carmichael Demo */}
        {subTab === 'carmichael' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Carmichael Number: n = 561 = 3 × 11 × 17</h3>
            <p className="demo-comparison__note">
              Carmichael numbers fool the Fermat test: a<sup>n-1</sup> ≡ 1 (mod n) for all a coprime to n.
              Miller-Rabin correctly identifies them as composite.
            </p>
            <button className="demo-btn" onClick={runCarmichael}>🃏 Run Carmichael Demo</button>

            {carmResult && (
              <div style={{ marginTop: '0.5rem' }}>
                <div className="mall-comparison">
                  <div className="mall-side mall-side--malleable">
                    <h4 className="mall-side__title">❌ Fermat Test (Fooled)</h4>
                    <div className="mall-side__detail">
                      <table className="birthday-table" style={{ width: '100%' }}>
                        <thead>
                          <tr><th>Base a</th><th>a<sup>560</sup> mod 561</th><th>Result</th></tr>
                        </thead>
                        <tbody>
                          {carmResult.fermatResults.map((r, i) => (
                            <tr key={i}>
                              <td>{r.base}</td>
                              <td><code>{r.result}</code></td>
                              <td style={{ color: r.passes ? 'var(--green)' : 'var(--red)' }}>{r.note}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                      <div className="mall-side__verdict mall-side__verdict--fail" style={{ marginTop: '0.3rem' }}>
                        {carmResult.fermatPasses}/{carmResult.fermatTotal} bases pass → Fermat says "prime" ⚠️
                      </div>
                    </div>
                  </div>

                  <div className="mall-side mall-side--secure">
                    <h4 className="mall-side__title">✅ Miller-Rabin (Correct)</h4>
                    <div className="mall-side__detail">
                      <div>Result: <strong style={{ color: 'var(--green)' }}>{carmResult.millerRabin.result}</strong></div>
                      <div>s = {carmResult.millerRabin.s}, d = {carmResult.millerRabin.d}</div>
                      {carmResult.millerRabin.rounds.map((r, i) => (
                        <div key={i} className="witness-trace__item" style={{ fontSize: '0.68rem' }}>
                          Round {i + 1}: a = {r.a}, verdict = <span style={{ color: r.verdict.includes('COMPOSITE') ? 'var(--red)' : 'var(--green)' }}>{r.verdict}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
                <div className="demo-comparison__note" style={{ marginTop: '0.3rem', fontStyle: 'italic' }}>
                  {carmResult.note}
                </div>
              </div>
            )}
          </div>
        )}

        {/* Benchmark */}
        {subTab === 'benchmark' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Prime Generation Benchmark</h3>
            <p className="demo-comparison__note">
              By the Prime Number Theorem, ~ln(2<sup>b</sup>)/2 ≈ b·ln(2)/2 candidates are tested on average.
            </p>
            <div className="control-group">
              <label className="control-label">Bit length:</label>
              <div className="birthday-slider-row">
                <input type="range" min="16" max="2048" step="16" value={benchBits}
                  onChange={e => setBenchBits(parseInt(e.target.value))} className="birthday-slider" />
                <span className="birthday-slider__value">{benchBits} bits</span>
              </div>
            </div>
            <button className="demo-btn" onClick={runBenchmark} disabled={isRunning}>
              {isRunning ? '⏳ Benchmarking...' : '📊 Run Benchmark (5 trials)'}
            </button>

            {benchResult && (
              <div style={{ marginTop: '0.5rem' }}>
                <table className="birthday-table" style={{ width: '100%' }}>
                  <thead>
                    <tr><th>Trial</th><th>Candidates</th><th>Time (ms)</th></tr>
                  </thead>
                  <tbody>
                    {benchResult.results.map((r, i) => (
                      <tr key={i}>
                        <td>{i + 1}</td>
                        <td>{r.candidates}</td>
                        <td>{r.timeMs}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
                  <div className="test-result__header">
                    <span className="test-result__status">{benchResult.bits}-bit Summary</span>
                  </div>
                  <div className="test-result__detail">
                    <div>Avg candidates: <strong>{benchResult.avgCandidates}</strong> (theoretical: ~{benchResult.theoretical})</div>
                    <div>Ratio empirical/theoretical: {benchResult.ratio}</div>
                    <div>Avg time: {benchResult.avgTimeMs} ms</div>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
