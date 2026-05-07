import { useState, useMemo } from 'react';
import { Encrypt, Decrypt, bitFlipDemo, cbcIVReuseAttack, ofbKeystreamReuseAttack, runCorrectnessTests } from '../crypto/modes.js';
import { bytesToHex, randomKey } from '../crypto/aes.js';

/**
 * ModeAnimator — PA#4 Interactive Demo
 * Block Cipher Mode Animator with CBC/OFB/CTR tabs,
 * bit-flip demo, IV-reuse attack, and correctness tests.
 */
export default function ModeAnimator() {
  const [keyHex] = useState(() => bytesToHex(randomKey()));
  const [mode, setMode] = useState('CBC');
  const [plaintext, setPlaintext] = useState('Hello World!!!!!Second Block!!!!Third block here!');
  const [flipBlock, setFlipBlock] = useState(null);
  const [showIVAttack, setShowIVAttack] = useState(false);
  const [showOFBAttack, setShowOFBAttack] = useState(false);
  const [showTests, setShowTests] = useState(false);
  const [ivAttack, setIvAttack] = useState(null);
  const [ofbAttack, setOfbAttack] = useState(null);
  const [testResults, setTestResults] = useState(null);

  const enc = useMemo(() => {
    try { return Encrypt(mode, keyHex, plaintext); } catch { return null; }
  }, [mode, keyHex, plaintext]);

  const ivOrNonce = enc ? (mode === 'CTR' ? enc.nonceHex : enc.ivHex) : '';
  const dec = useMemo(() => {
    if (!enc) return null;
    try { return Decrypt(mode, keyHex, ivOrNonce, enc.cHex); } catch { return null; }
  }, [mode, keyHex, enc, ivOrNonce]);

  const flipResult = useMemo(() => {
    if (flipBlock === null) return null;
    try { return bitFlipDemo(mode, keyHex, plaintext, flipBlock); } catch { return null; }
  }, [mode, keyHex, plaintext, flipBlock]);

  const handleIVAttack = () => { setIvAttack(cbcIVReuseAttack(keyHex)); setShowIVAttack(true); };
  const handleOFBAttack = () => { setOfbAttack(ofbKeystreamReuseAttack(keyHex)); setShowOFBAttack(true); };
  const handleTests = () => { setTestResults(runCorrectnessTests(keyHex)); setShowTests(true); };

  const modeInfo = {
    CBC: { desc: 'Cᵢ = E_k(Cᵢ₋₁ ⊕ Mᵢ)', parallel: '✗ / ✓', errorProp: '2 blocks' },
    OFB: { desc: 'Oᵢ = E_k(Oᵢ₋₁), Cᵢ = Mᵢ ⊕ Oᵢ', parallel: '✗ / ✗', errorProp: '1 block' },
    CTR: { desc: 'Cᵢ = Mᵢ ⊕ F_k(r+i)', parallel: '✓ / ✓', errorProp: '1 block' },
  };

  return (
    <section className="demo-panel" id="mode-animator">
      <div className="demo-panel__header demo-panel__header--pa2">
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa demo-panel__badge-pa--2">PA#4</span>
          Block Cipher Mode Animator
        </h2>
      </div>
      <div className="demo-panel__body">
        {/* Mode Tabs */}
        <div className="mode-tabs">
          {['CBC', 'OFB', 'CTR'].map(m => (
            <button key={m} className={`mode-tab ${mode === m ? 'mode-tab--active' : ''}`}
              onClick={() => { setMode(m); setFlipBlock(null); }}>
              {m}
            </button>
          ))}
        </div>

        {/* Mode Formula */}
        <div className="mode-formula">
          <code>{modeInfo[mode].desc}</code>
          <span className="mode-formula__props">
            Parallel: {modeInfo[mode].parallel} &nbsp;|&nbsp; Error prop: {modeInfo[mode].errorProp}
          </span>
        </div>

        {/* Plaintext Input */}
        <div className="control-group">
          <label className="control-label">Plaintext:</label>
          <input className="control-input" value={plaintext} onChange={e => setPlaintext(e.target.value)} spellCheck="false" />
        </div>

        {/* Block Animation */}
        {enc && enc.intermediates && (
          <div className="block-anim">
            <h3 className="demo-steps__title">Encryption — {enc.blocks} blocks</h3>
            <div className="block-anim__flow">
              {/* IV/Nonce */}
              <div className="block-box block-box--iv">
                <span className="block-box__label">{mode === 'CTR' ? 'Nonce' : 'IV'}</span>
                <code className="block-box__hex">{ivOrNonce.slice(0, 8)}...</code>
              </div>
              <span className="block-anim__arrow">→</span>

              {enc.intermediates.map((step, i) => (
                <div key={i} className="block-anim__block-group">
                  {/* Plaintext block */}
                  <div className="block-box block-box--plain">
                    <span className="block-box__label">M{i + 1}</span>
                    <code className="block-box__hex">{step.plainBlock?.slice(0, 8)}...</code>
                  </div>
                  <div className="block-anim__ops">
                    {mode === 'CBC' && <span className="block-anim__op">⊕ → E_k</span>}
                    {mode === 'OFB' && <span className="block-anim__op">E_k → ⊕</span>}
                    {mode === 'CTR' && <span className="block-anim__op">F_k({i}) → ⊕</span>}
                  </div>
                  {/* Ciphertext block */}
                  <div className={`block-box block-box--cipher ${flipBlock === i ? 'block-box--flipped' : ''}`}
                    onClick={() => setFlipBlock(flipBlock === i ? null : i)} title="Click to flip a bit">
                    <span className="block-box__label">C{i + 1}</span>
                    <code className="block-box__hex">{step.cipherBlock?.slice(0, 8)}...</code>
                  </div>
                  {i < enc.intermediates.length - 1 && <span className="block-anim__arrow">→</span>}
                </div>
              ))}
            </div>

            {/* IV/Nonce + Ciphertext */}
            <div className="demo-step-mini" style={{ marginTop: '0.5rem' }}>
              <span className="demo-step-mini__label">{mode === 'CTR' ? 'Nonce' : 'IV'}</span>
              <code className="demo-step-mini__hex">{ivOrNonce}</code>
            </div>
            <div className="demo-step-mini">
              <span className="demo-step-mini__label">Ciphertext</span>
              <code className="demo-step-mini__hex">{enc.cHex}</code>
            </div>
          </div>
        )}

        {/* Decryption result */}
        {dec && (
          <div className="demo-output">
            <h3 className="demo-output__title">Decrypted:</h3>
            <div className="demo-output__hex-box demo-output__hex-box--highlight">
              <code>{dec.message}</code>
            </div>
          </div>
        )}

        {/* Bit Flip Demo */}
        {flipResult && (
          <div className="flip-demo">
            <h3 className="demo-steps__title">🔨 Bit Flip in Block {flipBlock + 1} — Error Propagation ({mode})</h3>
            <div className="flip-demo__blocks">
              {flipResult.corrupted.map((isCorrupt, i) => (
                <div key={i} className={`block-box ${isCorrupt ? 'block-box--corrupted' : 'block-box--ok'}`}>
                  <span className="block-box__label">Block {i + 1}</span>
                  <code className="block-box__hex">{isCorrupt ? '❌ Corrupted' : '✓ OK'}</code>
                </div>
              ))}
            </div>
            <p className="demo-comparison__note">
              {mode === 'CBC'
                ? `CBC: ${flipResult.numCorrupted} blocks corrupted (flipped block + next block due to chaining)`
                : `${mode}: Only ${flipResult.numCorrupted} block corrupted (no error propagation)`}
            </p>
          </div>
        )}

        {/* Attack Buttons */}
        <div className="demo-controls-row" style={{ flexWrap: 'wrap', gap: '0.5rem' }}>
          <button className="demo-btn demo-btn--secondary" onClick={handleIVAttack}>
            🔓 CBC IV-Reuse Attack
          </button>
          <button className="demo-btn demo-btn--secondary" onClick={handleOFBAttack}>
            🔓 OFB Keystream-Reuse Attack
          </button>
          <button className="demo-btn" onClick={handleTests}>
            ✅ Run Correctness Tests
          </button>
        </div>

        {/* CBC IV-Reuse Attack Result */}
        {showIVAttack && ivAttack && (
          <div className="test-result test-result--fail">
            <div className="test-result__header">
              <span className="test-result__status test-result__status--fail">❌ CBC IV-REUSE ATTACK</span>
            </div>
            <div className="test-result__detail">
              <div>m₁: "{ivAttack.m1}"</div>
              <div>m₂: "{ivAttack.m2}"</div>
              <div style={{ marginTop: '0.3rem' }}>
                {ivAttack.matches.map((m, i) => (
                  <span key={i} className={`attack-block ${m.match ? 'attack-block--match' : ''}`}>
                    Block {i}: {m.match ? '🔴 MATCH' : '✓ Different'}
                  </span>
                ))}
              </div>
              <div style={{ marginTop: '0.3rem' }}>{ivAttack.message}</div>
            </div>
          </div>
        )}

        {/* OFB Keystream-Reuse Attack Result */}
        {showOFBAttack && ofbAttack && (
          <div className="test-result test-result--fail">
            <div className="test-result__header">
              <span className="test-result__status test-result__status--fail">❌ OFB KEYSTREAM-REUSE ATTACK</span>
            </div>
            <div className="test-result__detail">
              <div>c₁ ⊕ c₂ = {ofbAttack.xorCiphertexts}</div>
              <div>m₁ ⊕ m₂ = {ofbAttack.expectedPlaintextXor}</div>
              <div>Match: {ofbAttack.xorMatches ? '✓ XOR of ciphertexts reveals plaintext XOR' : '?'}</div>
              <div style={{ marginTop: '0.3rem' }}>{ofbAttack.message}</div>
            </div>
          </div>
        )}

        {/* Correctness Tests */}
        {showTests && testResults && (
          <div className="test-results">
            <h3 className="test-results__title">Dec(Enc(M)) = M — Correctness Tests</h3>
            {testResults.map((t, i) => (
              <div key={i} className={`test-result ${t.pass ? 'test-result--pass' : 'test-result--fail'}`}>
                <div className="test-result__header">
                  <span className={`test-result__status ${t.pass ? '' : 'test-result__status--fail'}`}>
                    {t.pass ? '✅' : '❌'} {t.mode}
                  </span>
                  <span className="test-result__name">{t.label}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  );
}
