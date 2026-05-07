import { useState, useMemo } from 'react';
import { Enc, Dec, cpaChallenge, runCPAGame } from '../crypto/cpa.js';
import { bytesToHex, randomKey } from '../crypto/aes.js';

/**
 * CPAGamePanel — PA#3 Interactive Demo
 * Student acts as adversary in the IND-CPA game.
 */
export default function CPAGamePanel() {
  const [keyHex] = useState(() => bytesToHex(randomKey()));
  const [m0, setM0] = useState('Attack at dawn!!');
  const [m1, setM1] = useState('Defend the fort!');
  const [reuseNonce, setReuseNonce] = useState(false);
  const [challenge, setChallenge] = useState(null);
  const [history, setHistory] = useState([]);
  const [autoResult, setAutoResult] = useState(null);

  const correctCount = history.filter(h => h.correct).length;
  const totalRounds = history.length;
  const advantage = totalRounds > 0 ? Math.abs((correctCount / totalRounds) - 0.5) * 2 : 0;

  // Enc/Dec demo
  const [demoPlain, setDemoPlain] = useState('Hello, World!');
  const demoEnc = useMemo(() => {
    try { return Enc(keyHex, demoPlain); } catch { return null; }
  }, [keyHex, demoPlain]);
  const demoDec = useMemo(() => {
    if (!demoEnc) return null;
    try { return Dec(keyHex, demoEnc.rHex, demoEnc.cHex); } catch { return null; }
  }, [keyHex, demoEnc]);

  const handleEncrypt = () => {
    const ch = cpaChallenge(keyHex, m0, m1, reuseNonce);
    setChallenge(ch);
  };

  const handleGuess = (guess) => {
    if (!challenge) return;
    const correct = guess === challenge.b;
    setHistory(prev => [...prev, { round: prev.length, b: challenge.b, guess, correct, cHex: challenge.cHex.slice(0, 20) + '...' }]);
    setChallenge(null);
  };

  const handleAutoRun = () => {
    const result = runCPAGame(20, reuseNonce);
    setAutoResult(result);
  };

  const handleReset = () => { setHistory([]); setChallenge(null); setAutoResult(null); };

  return (
    <section className="demo-panel" id="cpa-game-panel">
      <div className="demo-panel__header demo-panel__header--pa1">
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa">PA#3</span>
          IND-CPA Security Game
        </h2>
        <label className="toggle-nonce-label">
          <input type="checkbox" checked={reuseNonce} onChange={e => { setReuseNonce(e.target.checked); handleReset(); }} />
          <span className={`toggle-nonce ${reuseNonce ? 'toggle-nonce--broken' : ''}`}>
            {reuseNonce ? '🔓 Nonce Reuse (BROKEN)' : '🔒 Fresh Nonce (Secure)'}
          </span>
        </label>
      </div>
      <div className="demo-panel__body">
        {/* Enc/Dec Demo */}
        <div className="demo-steps">
          <h3 className="demo-steps__title">Encrypt / Decrypt Demo</h3>
          <div className="control-group">
            <label className="control-label">Plaintext:</label>
            <input className="control-input" value={demoPlain} onChange={e => setDemoPlain(e.target.value)} spellCheck="false" />
          </div>
          {demoEnc && (
            <div className="demo-step-mini"><span className="demo-step-mini__label">r (nonce)</span><code className="demo-step-mini__hex">{demoEnc.rHex}</code></div>
          )}
          {demoEnc && (
            <div className="demo-step-mini"><span className="demo-step-mini__label">Ciphertext</span><code className="demo-step-mini__hex">{demoEnc.cHex}</code></div>
          )}
          {demoDec && (
            <div className="demo-step-mini"><span className="demo-step-mini__label">Decrypted</span><code className="demo-step-mini__hex demo-step-mini__bit">{demoDec.message}</code></div>
          )}
        </div>

        {/* Game Controls */}
        <div className="demo-steps">
          <h3 className="demo-steps__title">CPA Game — You Are the Adversary</h3>
          <div className="demo-controls-row">
            <div className="control-group" style={{ flex: 1 }}>
              <label className="control-label">m₀:</label>
              <input className="control-input" value={m0} onChange={e => setM0(e.target.value)} spellCheck="false" />
            </div>
            <div className="control-group" style={{ flex: 1 }}>
              <label className="control-label">m₁:</label>
              <input className="control-input" value={m1} onChange={e => setM1(e.target.value)} spellCheck="false" />
            </div>
          </div>

          <button className="demo-btn" onClick={handleEncrypt} disabled={!!challenge}>
            🎲 Encrypt (Challenger picks b ∈ {'{0,1}'})
          </button>

          {challenge && (
            <div className="cpa-challenge">
              <div className="cpa-challenge__label">C* = Enc(m<sub>b</sub>):</div>
              <code className="cpa-challenge__cipher">{challenge.cHex}</code>
              <div className="cpa-challenge__buttons">
                <button className="demo-btn demo-btn--guess" onClick={() => handleGuess(0)}>Guess b=0 (m₀)</button>
                <button className="demo-btn demo-btn--guess" onClick={() => handleGuess(1)}>Guess b=1 (m₁)</button>
              </div>
            </div>
          )}
        </div>

        {/* Score */}
        {totalRounds > 0 && (
          <div className="cpa-score">
            <div className="cpa-score__row">
              <span>Rounds: <strong>{totalRounds}</strong></span>
              <span>Correct: <strong>{correctCount}</strong></span>
              <span className={`cpa-score__adv ${advantage > 0.3 ? 'cpa-score__adv--broken' : ''}`}>
                Advantage: <strong>{advantage.toFixed(3)}</strong>
              </span>
            </div>
            <div className="bit-ratio__bar" style={{ marginTop: '0.5rem' }}>
              <div className="bit-ratio__fill" style={{ width: `${(correctCount / totalRounds) * 100}%`, background: advantage > 0.3 ? 'var(--red)' : 'var(--green)' }} />
            </div>
            <div className="bit-ratio__labels">
              <span>0%</span><span>50% (random)</span><span>100%</span>
            </div>
          </div>
        )}

        {/* Auto-run */}
        <button className="demo-btn demo-btn--secondary" onClick={handleAutoRun}>
          ⚡ Auto-run 20 rounds (simulated adversary)
        </button>
        {autoResult && (
          <div className={`test-result ${autoResult.advantage < 0.3 ? 'test-result--pass' : 'test-result--fail'}`}>
            <div className="test-result__header">
              <span className={`test-result__status ${autoResult.advantage < 0.3 ? '' : 'test-result__status--fail'}`}>
                {autoResult.advantage < 0.3 ? '✅ SECURE' : '❌ BROKEN'}
              </span>
              <span className="test-result__pvalue">Advantage = {autoResult.advantage}</span>
            </div>
            <div className="test-result__detail">{autoResult.message}</div>
          </div>
        )}

        {/* History */}
        {history.length > 0 && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Game History (last 10)</h3>
            <div className="demo-steps__list">
              {history.slice(-10).map((h, i) => (
                <div key={i} className={`demo-step-mini ${h.correct ? 'demo-step-mini--correct' : 'demo-step-mini--wrong'}`}>
                  <span className="demo-step-mini__depth">R{h.round + 1}</span>
                  <span className="demo-step-mini__label">b={h.b}, guess={h.guess}</span>
                  <span className={`demo-step-mini__bit ${h.correct ? 'demo-step-mini__bit--left' : 'demo-step-mini__bit--right'}`}>
                    {h.correct ? '✓' : '✗'}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        <button className="demo-btn" onClick={handleReset} style={{ opacity: 0.6 }}>Reset Game</button>
      </div>
    </section>
  );
}
