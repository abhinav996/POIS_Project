import { useState } from 'react';
import {
  otFullProtocol, receiverPrivacyDemo, senderPrivacyDemo, correctnessTest,
} from '../crypto/ot.js';

/**
 * OTPanel — PA#18 Interactive Demo
 * "Play the OT Receiver" panel
 */
export default function OTPanel() {
  const [subTab, setSubTab] = useState('play'); // play | privacy | correctness
  const [choiceBit, setChoiceBit] = useState(null);
  const [otResult, setOtResult] = useState(null);
  const [cheatResult, setCheatResult] = useState(null);
  const [isRunning, setIsRunning] = useState(false);
  const [recvPrivacy, setRecvPrivacy] = useState(null);
  const [sendPrivacy, setSendPrivacy] = useState(null);
  const [correctResult, setCorrectResult] = useState(null);

  // Alice's hidden messages (random)
  const [m0] = useState(BigInt(Math.floor(Math.random() * 900) + 100));
  const [m1] = useState(BigInt(Math.floor(Math.random() * 900) + 100));

  const runOT = (b) => {
    setChoiceBit(b);
    setCheatResult(null);
    setIsRunning(true);
    setTimeout(() => {
      setOtResult(otFullProtocol(b, m0, m1));
      setIsRunning(false);
    }, 50);
  };

  const runCheat = () => {
    setIsRunning(true);
    setTimeout(() => {
      setCheatResult(senderPrivacyDemo());
      setIsRunning(false);
    }, 50);
  };

  const runRecvPrivacy = () => {
    setIsRunning(true);
    setTimeout(() => {
      setRecvPrivacy(receiverPrivacyDemo(50));
      setIsRunning(false);
    }, 50);
  };

  const runSendPrivacy = () => {
    setIsRunning(true);
    setTimeout(() => {
      setSendPrivacy(senderPrivacyDemo());
      setIsRunning(false);
    }, 50);
  };

  const runCorrectness = () => {
    setIsRunning(true);
    setTimeout(() => {
      setCorrectResult(correctnessTest(100));
      setIsRunning(false);
    }, 50);
  };

  const fmt = (v) => v && v.length > 16 ? v.slice(0, 8) + '...' + v.slice(-6) : v;

  return (
    <section className="demo-panel" id="ot-panel">
      <div className="demo-panel__header" style={{ borderLeft: '3px solid #0984e3' }}>
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa" style={{ background: '#0984e3' }}>PA#18</span>
          Oblivious Transfer (Bellare-Micali)
        </h2>
      </div>
      <div className="demo-panel__body">
        <div className="mode-tabs">
          <button className={`mode-tab ${subTab === 'play' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('play')}>🎮 Play OT</button>
          <button className={`mode-tab ${subTab === 'privacy' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('privacy')}>🔒 Privacy</button>
          <button className={`mode-tab ${subTab === 'correctness' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('correctness')}>✅ Correctness</button>
        </div>

        {/* Play OT */}
        {subTab === 'play' && (
          <div className="demo-steps">
            <div className="mall-comparison">
              {/* Alice's Panel (hidden) */}
              <div className="mall-side mall-side--malleable">
                <h4 className="mall-side__title">📧 Alice (Sender)</h4>
                <div className="mall-side__detail">
                  <div>m₀ = <code>{otResult ? m0.toString() : '████'}</code> {!otResult && '(hidden)'}</div>
                  <div>m₁ = <code>{otResult ? m1.toString() : '████'}</code> {!otResult && '(hidden)'}</div>
                  {otResult && <div style={{ fontSize: '0.65rem', marginTop: '0.2rem' }}>Alice does NOT know b.</div>}
                </div>
              </div>

              {/* Bob's Panel (interactive) */}
              <div className="mall-side mall-side--secure">
                <h4 className="mall-side__title">🔑 Bob (Receiver)</h4>
                <div className="mall-side__detail">
                  <div style={{ marginBottom: '0.3rem' }}>Choose your bit:</div>
                  <div className="demo-controls-row">
                    <button className="demo-btn" onClick={() => runOT(0)} disabled={isRunning}
                      style={choiceBit === 0 ? { border: '2px solid var(--green)' } : {}}>
                      Choose 0
                    </button>
                    <button className="demo-btn" onClick={() => runOT(1)} disabled={isRunning}
                      style={choiceBit === 1 ? { border: '2px solid var(--green)' } : {}}>
                      Choose 1
                    </button>
                  </div>
                </div>
              </div>
            </div>

            {otResult && (
              <div style={{ marginTop: '0.5rem' }}>
                <div className="test-result test-result--pass">
                  <div className="test-result__header">
                    <span className="test-result__status">Protocol Log</span>
                  </div>
                  <div className="test-result__detail">
                    <div>1. Bob generates key pairs (pk₀, pk₁) with choice b = {otResult.b}</div>
                    <div>2. (pk₀, pk₁) sent to Alice</div>
                    <div>3. Alice encrypts: C₀ = Enc(pk₀, m₀), C₁ = Enc(pk₁, m₁)</div>
                    <div>4. Bob decrypts C_{otResult.b}: <strong>m_{otResult.b} = {otResult.result}</strong></div>
                  </div>
                </div>

                <div className="mall-comparison" style={{ marginTop: '0.3rem' }}>
                  <div className="mall-side mall-side--secure">
                    <h4 className="mall-side__title">✅ Result</h4>
                    <div className="mall-side__detail">
                      <div>m_{otResult.b} = <strong>{otResult.result}</strong></div>
                      <div>m_{1 - otResult.b} = <strong>??</strong> (cannot decrypt)</div>
                    </div>
                  </div>
                  <div className="mall-side mall-side--malleable">
                    <h4 className="mall-side__title">📜 Transcript</h4>
                    <div className="mall-side__detail" style={{ fontSize: '0.6rem' }}>
                      <div>pk₀.h: {fmt(otResult.transcript.pk0_h)}</div>
                      <div>pk₁.h: {fmt(otResult.transcript.pk1_h)}</div>
                      <div>C₀.c₁: {fmt(otResult.transcript.C0_c1)}</div>
                      <div>C₁.c₁: {fmt(otResult.transcript.C1_c1)}</div>
                    </div>
                  </div>
                </div>

                <button className="demo-btn demo-btn--secondary" onClick={runCheat} style={{ marginTop: '0.3rem' }} disabled={isRunning}>
                  🕵️ Cheat Attempt (brute-force C_{1 - otResult.b})
                </button>

                {cheatResult && (
                  <div className={`test-result ${cheatResult.bruteForce.found ? 'test-result--fail' : 'test-result--pass'}`} style={{ marginTop: '0.3rem' }}>
                    <div className="test-result__detail">
                      <div>Searched {cheatResult.bruteForce.searchSpace} secret keys in {cheatResult.bruteForce.timeMs} ms</div>
                      <div>{cheatResult.note}</div>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* Privacy Demos */}
        {subTab === 'privacy' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Privacy Demonstrations</h3>

            <div className="demo-controls-row">
              <button className="demo-btn" onClick={runRecvPrivacy} disabled={isRunning}>
                🔒 Receiver Privacy (50 trials)
              </button>
              <button className="demo-btn demo-btn--secondary" onClick={runSendPrivacy} disabled={isRunning}>
                🔓 Sender Privacy
              </button>
            </div>

            {recvPrivacy && (
              <div className="test-result test-result--pass" style={{ marginTop: '0.3rem' }}>
                <div className="test-result__header">
                  <span className="test-result__status">Receiver Privacy (Task 2)</span>
                </div>
                <div className="test-result__detail">
                  <div style={{ background: 'rgba(255,255,255,0.04)', padding: '0.4rem', borderRadius: '4px', marginBottom: '0.3rem', fontSize: '0.7rem' }}>
                    <strong>Why it works:</strong> Given (pk₀, pk₁), the sender cannot determine b because pk₁₋ᵦ 
                    was constructed <em>without a trapdoor</em> — both keys are computationally indistinguishable 
                    under the DDH assumption. Each pkᵢ.h is a random group element of the form g^x mod p.
                  </div>
                  <div>Sender's guesses: <strong>{recvPrivacy.correct}/{recvPrivacy.trials}</strong></div>
                  <div>Advantage: <strong>{recvPrivacy.advantage}</strong> (should be ≈ 0 under DDH)</div>
                  <div>Expected by random guessing: {Math.round(recvPrivacy.trials / 2)}/{recvPrivacy.trials}</div>
                  <div style={{ marginTop: '0.2rem', fontSize: '0.65rem' }}>
                    Both pk₀.h and pk₁.h are elements of the order-q subgroup of ℤ*_p. 
                    Distinguishing them requires solving DDH, which is computationally hard for q ≈ 2³¹.
                  </div>
                  <div style={{ fontStyle: 'italic', marginTop: '0.2rem' }}>{recvPrivacy.note}</div>
                </div>
              </div>
            )}

            {sendPrivacy && (
              <div className={`test-result ${sendPrivacy.bruteForce.found ? 'test-result--fail' : 'test-result--pass'}`} style={{ marginTop: '0.3rem' }}>
                <div className="test-result__header">
                  <span className="test-result__status">Sender Privacy (Task 3)</span>
                </div>
                <div className="test-result__detail">
                  <div style={{ background: 'rgba(255,255,255,0.04)', padding: '0.4rem', borderRadius: '4px', marginBottom: '0.3rem', fontSize: '0.7rem' }}>
                    <strong>Why it works:</strong> The receiver has no sk₁₋ᵦ (it was never generated). 
                    Decrypting C₁₋ᵦ requires solving the DLP on pk₁₋ᵦ.h = g^x to recover x, 
                    which is infeasible for large parameters.
                  </div>
                  <div>Choice bit b = {sendPrivacy.b}</div>
                  <div>Receiver correctly got: m_{sendPrivacy.b} = <strong>{sendPrivacy.m_b_correct}</strong></div>
                  <div style={{ marginTop: '0.2rem' }}>
                    <strong>Brute-force attempt on C_{'{'}1-{sendPrivacy.b}{'}'}:</strong>
                  </div>
                  <div>Search space: [2, {sendPrivacy.bruteForce.searchSpace}] candidate secret keys</div>
                  <div>Time: {sendPrivacy.bruteForce.timeMs} ms</div>
                  <div>Result: {sendPrivacy.bruteForce.found 
                    ? <span style={{ color: 'var(--red)' }}>Found (small parameters!)</span> 
                    : <span style={{ color: 'var(--green)' }}>Not found — DLP hard</span>}
                  </div>
                  <div style={{ fontSize: '0.65rem', marginTop: '0.2rem' }}>
                    Full DLP on q ≈ 2³¹ requires ~2³¹ steps. At 10⁹ ops/sec: ~2.1 seconds.
                    At real parameters (q ≈ 2²⁵⁶): computationally infeasible.
                  </div>
                  <div style={{ fontStyle: 'italic', marginTop: '0.2rem' }}>{sendPrivacy.note}</div>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Correctness Test */}
        {subTab === 'correctness' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Correctness Test (100 Trials)</h3>
            <button className="demo-btn" onClick={runCorrectness} disabled={isRunning}>
              {isRunning ? '⏳ Running 100 trials...' : '✅ Run 100-Trial Test'}
            </button>

            {correctResult && (
              <div className={`test-result ${correctResult.allPassed ? 'test-result--pass' : 'test-result--fail'}`} style={{ marginTop: '0.3rem' }}>
                <div className="test-result__header">
                  <span className="test-result__status">{correctResult.passed}/{correctResult.trials} Passed</span>
                </div>
                <div className="test-result__detail">
                  <div>{correctResult.note}</div>
                  {correctResult.failures.length > 0 && correctResult.failures.map((f, i) => (
                    <div key={i} style={{ color: 'var(--red)', fontSize: '0.65rem' }}>
                      Trial {f.trial}: b={f.b}, m0={f.m0}, m1={f.m1}, got={f.got}, expected={f.expected}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
