import { useState, useMemo, useCallback, useRef } from 'react';
import { dlpHash, birthdayCollisionFinder, runIntegrationTests, collisionImpliesDLP, CRHF_P, CRHF_G, CRHF_H } from '../crypto/dlpHash.js';

/**
 * DLPHashPanel — PA#8 Interactive Demo
 * "DLP Hash Live" — hash messages, collision hunt, birthday attack, integration tests.
 */
export default function DLPHashPanel() {
  const [message, setMessage] = useState('Hello DLP Hash!');
  const [subTab, setSubTab] = useState('hash'); // hash | birthday | tests | proof
  const [collisionResult, setCollisionResult] = useState(null);
  const [birthdayBits, setBirthdayBits] = useState(16);
  const [isHunting, setIsHunting] = useState(false);
  const [huntProgress, setHuntProgress] = useState(0);
  const [testResults, setTestResults] = useState(null);
  const [proofResult, setProofResult] = useState(null);
  const abortRef = useRef(false);

  // Live hash
  const hashResult = useMemo(() => {
    try { return dlpHash(message); } catch(e) { return null; }
  }, [message]);

  // Truncated hash for birthday demo
  const truncResult = useMemo(() => {
    try { return dlpHash(message, birthdayBits); } catch { return null; }
  }, [message, birthdayBits]);

  // Birthday attack
  const runBirthdayAttack = useCallback(() => {
    setIsHunting(true);
    setCollisionResult(null);
    setHuntProgress(0);
    abortRef.current = false;

    // Run async-like with setTimeout to keep UI responsive
    setTimeout(() => {
      const result = birthdayCollisionFinder(birthdayBits, 100000, (count) => {
        setHuntProgress(count);
      });
      setCollisionResult(result);
      setIsHunting(false);
    }, 50);
  }, [birthdayBits]);

  const handleTests = () => setTestResults(runIntegrationTests());
  const handleProof = () => setProofResult(collisionImpliesDLP());

  const expectedCollisions = Math.round(Math.pow(2, birthdayBits / 2));
  const progressPct = collisionResult?.found
    ? 100
    : Math.min(100, Math.round((huntProgress / expectedCollisions) * 100));

  return (
    <section className="demo-panel" id="dlp-hash-panel">
      <div className="demo-panel__header demo-panel__header--pa2">
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa demo-panel__badge-pa--2">PA#8</span>
          DLP Hash — Collision-Resistant Hash Function
        </h2>
      </div>
      <div className="demo-panel__body">
        {/* Sub-tabs */}
        <div className="mode-tabs">
          <button className={`mode-tab ${subTab === 'hash' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('hash')}>🔐 Live Hash</button>
          <button className={`mode-tab ${subTab === 'birthday' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('birthday')}>🎂 Collision Hunt</button>
          <button className={`mode-tab ${subTab === 'tests' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('tests')}>✅ Integration</button>
          <button className={`mode-tab ${subTab === 'proof' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('proof')}>🔬 CR ⟹ DLP</button>
        </div>

        {/* Group Parameters */}
        <div className="demo-step-mini" style={{ fontSize: '0.65rem' }}>
          <span className="demo-step-mini__label">Group</span>
          <code className="demo-step-mini__hex">p = {CRHF_P.toString(16)}, g = {CRHF_G.toString()}, ĥ = {CRHF_H.toString(16).slice(0, 8)}...</code>
        </div>

        {/* Live Hash Tab */}
        {subTab === 'hash' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">DLP_Hash(M) = Merkle-Damgård(M, g^x·ĥ^y)</h3>
            <div className="control-group">
              <label className="control-label">Message:</label>
              <input className="control-input" value={message} onChange={e => setMessage(e.target.value)} spellCheck="false" />
            </div>
            {hashResult && (
              <>
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">Blocks</span>
                  <code className="demo-step-mini__hex">{hashResult.blocks}</code>
                </div>
                {hashResult.intermediates.map((step, i) => (
                  <div key={i} className="demo-step-mini">
                    <span className="demo-step-mini__label">z{i + 1}</span>
                    <code className="demo-step-mini__hex">{step.chainHex}</code>
                  </div>
                ))}
                <div className="demo-output">
                  <h3 className="demo-output__title">Digest</h3>
                  <div className="demo-output__hex-box demo-output__hex-box--highlight">
                    <code>{hashResult.digestHex}</code>
                  </div>
                </div>
              </>
            )}
          </div>
        )}

        {/* Birthday Collision Hunt */}
        {subTab === 'birthday' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Birthday Attack — Collision Hunt</h3>
            <div className="control-group">
              <label className="control-label">Output bits (n):</label>
              <div className="birthday-slider-row">
                <input type="range" min="8" max="20" step="2" value={birthdayBits}
                  onChange={e => setBirthdayBits(parseInt(e.target.value))}
                  className="birthday-slider" />
                <span className="birthday-slider__value">{birthdayBits} bits</span>
                <span className="birthday-slider__expected">Expected: 2^{birthdayBits / 2} = {expectedCollisions} hashes</span>
              </div>
            </div>

            {truncResult && (
              <div className="demo-step-mini">
                <span className="demo-step-mini__label">Truncated hash</span>
                <code className="demo-step-mini__hex">{truncResult.truncatedHex || truncResult.digestHex}</code>
              </div>
            )}

            <button className="demo-btn" onClick={runBirthdayAttack} disabled={isHunting}>
              {isHunting ? '⏳ Hunting...' : '🎂 Run Birthday Attack'}
            </button>

            {/* Progress Bar */}
            <div className="birthday-progress">
              <div className="birthday-progress__bar">
                <div className="birthday-progress__fill" style={{ width: `${progressPct}%` }} />
              </div>
              <div className="birthday-progress__stats">
                <span>Hashes: {collisionResult?.evaluations || huntProgress}</span>
                <span>Expected: 2^{birthdayBits / 2} = {expectedCollisions}</span>
                <span>{progressPct}%</span>
              </div>
            </div>

            {/* Collision Result */}
            {collisionResult && collisionResult.found && (
              <div className="test-result test-result--pass">
                <div className="test-result__header">
                  <span className="test-result__status">💥 COLLISION FOUND</span>
                  <span className="test-result__pvalue">
                    {collisionResult.evaluations} evals (ratio: {collisionResult.ratio}×)
                  </span>
                </div>
                <div className="test-result__detail">
                  <div>Input 1: <code>{collisionResult.input1.length > 40 ? collisionResult.input1.slice(0, 40) + '...' : collisionResult.input1}</code></div>
                  <div>Input 2: <code>{collisionResult.input2.length > 40 ? collisionResult.input2.slice(0, 40) + '...' : collisionResult.input2}</code></div>
                  <div>Hash: <code>{collisionResult.hash}</code></div>
                  <div style={{ marginTop: '0.3rem', fontStyle: 'italic' }}>{collisionResult.message}</div>
                </div>
              </div>
            )}
            {collisionResult && !collisionResult.found && (
              <div className="test-result test-result--fail">
                <div className="test-result__header">
                  <span className="test-result__status test-result__status--fail">No collision</span>
                </div>
                <div className="test-result__detail">{collisionResult.message}</div>
              </div>
            )}
          </div>
        )}

        {/* Integration Tests */}
        {subTab === 'tests' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Integration Tests — 5 Messages</h3>
            <button className="demo-btn" onClick={handleTests}>✅ Run Integration Tests</button>
            {testResults && (
              <>
                <div className={`test-result ${testResults.pass ? 'test-result--pass' : 'test-result--fail'}`}>
                  <div className="test-result__header">
                    <span className={`test-result__status ${testResults.pass ? '' : 'test-result__status--fail'}`}>
                      {testResults.pass ? '✅ ALL PASS' : '❌ FAILED'}
                    </span>
                    <span className="test-result__pvalue">{testResults.message}</span>
                  </div>
                </div>
                <div className="signed-list">
                  <div className="signed-list__scroll">
                    {testResults.results.map((r, i) => (
                      <div key={i} className="signed-list__item">
                        <span className="signed-list__idx">{i + 1}</span>
                        <code className="signed-list__msg">{r.message} ({r.msgLength}B, {r.blocks} blocks)</code>
                        <code className="signed-list__tag">{r.digestHex}</code>
                      </div>
                    ))}
                  </div>
                </div>
              </>
            )}
          </div>
        )}

        {/* Collision ⟹ DLP Proof */}
        {subTab === 'proof' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Collision Resistance ⟹ DLP</h3>
            <p className="demo-comparison__note" style={{ marginBottom: '0.5rem' }}>
              If (x,y) ≠ (x',y') but h(x,y) = h(x',y'), then log_g(ĥ) = (x-x')/(y'-y) mod q.
            </p>
            <button className="demo-btn" onClick={handleProof}>🔬 Run Proof Demo</button>
            {proofResult && (
              <div className={`test-result ${proofResult.alphaMatch ? 'test-result--pass' : 'test-result--fail'}`}>
                <div className="test-result__header">
                  <span className={`test-result__status ${proofResult.alphaMatch ? '' : 'test-result__status--fail'}`}>
                    {proofResult.alphaMatch ? '✅ α RECOVERED' : '❌ FAILED'}
                  </span>
                </div>
                <div className="test-result__detail">
                  <div>(x₁, y₁) = ({proofResult.x1}, {proofResult.y1})</div>
                  <div>(x₂, y₂) = ({proofResult.x2}, {proofResult.y2})</div>
                  <div>h(x₁,y₁) = <code>{proofResult.h1}</code></div>
                  <div>h(x₂,y₂) = <code>{proofResult.h2}</code></div>
                  <div>Collision: {proofResult.collide ? '✓ YES' : '✗ NO'}</div>
                  <div style={{ marginTop: '0.3rem' }}>
                    Recovered α = {proofResult.recoveredAlpha}
                    {proofResult.alphaMatch && ' = actual α ✓'}
                  </div>
                  <div style={{ marginTop: '0.3rem', fontStyle: 'italic' }}>{proofResult.message}</div>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
