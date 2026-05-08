import { useState, useRef } from 'react';
import { Mac, Vrfy, cbcMac, macAsPRFTest, eufCMAGame, lengthExtensionDemo } from '../crypto/mac.js';
import { bytesToHex, randomKey } from '../crypto/aes.js';

/**
 * MACPanel — PA#5 Interactive Demo
 * "MAC Forge Attempt" — student acts as EUF-CMA adversary.
 * Includes signed message list, forgery attempt, length-extension tab.
 */
export default function MACPanel() {
  const [macType, setMacType] = useState('CBC');
  const [subTab, setSubTab] = useState('forge'); // forge | lenext | prftest
  const gameRef = useRef(null);
  const [signedPairs, setSignedPairs] = useState([]);
  const [forgeMsg, setForgeMsg] = useState('');
  const [forgeTag, setForgeTag] = useState('');
  const [forgeryResults, setForgeryResults] = useState([]);
  const [prfTestResult, setPrfTestResult] = useState(null);
  const [lenExtResult, setLenExtResult] = useState(null);

  // Demo: sign a message
  const [demoMsg, setDemoMsg] = useState('Hello MAC World!');
  const [demoKeyHex, setDemoKeyHex] = useState(() => bytesToHex(randomKey()));
  const [demoTag, setDemoTag] = useState('');

  const handleSign = () => {
    try {
      const tag = Mac(macType, demoKeyHex, demoMsg);
      setDemoTag(tag);
    } catch { setDemoTag('Error'); }
  };

  const handleVerify = () => {
    const valid = Vrfy(macType, demoKeyHex, demoMsg, demoTag);
    alert(valid ? '✅ Tag is VALID' : '❌ Tag is INVALID');
  };

  // EUF-CMA Game
  const startGame = () => {
    const game = eufCMAGame(macType, 50);
    gameRef.current = game;
    setSignedPairs(game.signedPairs); // show all 50
    setDemoKeyHex(game.keyHex); // use the game's key for Sign & Verify too
    setForgeryResults([]);
    setForgeMsg('');
    setForgeTag('');
    setDemoTag('');
  };

  const handleForgery = () => {
    if (!gameRef.current || !forgeMsg) return;
    const result = gameRef.current.attemptForgery(forgeMsg, forgeTag);
    setForgeryResults(prev => [result, ...prev].slice(0, 20));
  };

  // MAC ⇒ PRF test
  const handlePRFTest = () => {
    const result = macAsPRFTest(demoKeyHex, 100);
    setPrfTestResult(result);
  };

  // Length extension
  const [lenExtMsg, setLenExtMsg] = useState('Transfer $100!!');
  const [lenExtSuffix, setLenExtSuffix] = useState(' to Evil Corp');
  const handleLenExt = () => {
    const result = lengthExtensionDemo(demoKeyHex, lenExtMsg, lenExtSuffix);
    setLenExtResult(result);
  };

  const attempts = forgeryResults.length;
  const successes = forgeryResults.filter(r => r.accepted).length;

  return (
    <section className="demo-panel" id="mac-panel">
      <div className="demo-panel__header demo-panel__header--pa1">
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa">PA#5</span>
          Message Authentication Codes
        </h2>
        <div className="mode-tabs" style={{ marginLeft: 'auto' }}>
          <button className={`mode-tab ${macType === 'PRF' ? 'mode-tab--active' : ''}`} onClick={() => setMacType('PRF')}>PRF-MAC</button>
          <button className={`mode-tab ${macType === 'CBC' ? 'mode-tab--active' : ''}`} onClick={() => setMacType('CBC')}>CBC-MAC</button>
          <button className="mode-tab" disabled title="Stub — PA#10" style={{ opacity: 0.4 }}>HMAC</button>
        </div>
      </div>
      <div className="demo-panel__body">
        {/* Sub-tabs */}
        <div className="mode-tabs">
          <button className={`mode-tab ${subTab === 'forge' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('forge')}>🔐 EUF-CMA Game</button>
          <button className={`mode-tab ${subTab === 'lenext' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('lenext')}>⚔️ Length Extension</button>
          <button className={`mode-tab ${subTab === 'prftest' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('prftest')}>🔄 MAC ⇒ PRF</button>
        </div>

        {/* MAC Sign/Verify Demo */}
        <div className="demo-steps">
          <h3 className="demo-steps__title">Sign &amp; Verify ({macType})</h3>
          <div className="control-group">
            <label className="control-label">Message:</label>
            <input className="control-input" value={demoMsg} onChange={e => setDemoMsg(e.target.value)} spellCheck="false" />
          </div>
          <div className="demo-controls-row">
            <button className="demo-btn" onClick={handleSign}>🏷️ Mac(k, m)</button>
            <button className="demo-btn demo-btn--secondary" onClick={handleVerify} disabled={!demoTag}>✅ Vrfy(k, m, t)</button>
          </div>
          {demoTag && (
            <div className="demo-step-mini">
              <span className="demo-step-mini__label">Tag t</span>
              <code className="demo-step-mini__hex">{demoTag}</code>
            </div>
          )}
        </div>

        {/* Forge Tab */}
        {subTab === 'forge' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">EUF-CMA Forgery Game</h3>
            <button className="demo-btn" onClick={startGame}>🎲 Start New Game (50 signed pairs)</button>

            {signedPairs.length > 0 && (
              <>
                <div className="signed-list">
                  <h4 className="signed-list__title">Signed Messages ({signedPairs.length} of 50)</h4>
                  <div className="signed-list__scroll">
                    {signedPairs.map((p, i) => (
                      <div key={i} className="signed-list__item">
                        <span className="signed-list__idx">{i + 1}</span>
                        <code className="signed-list__msg">{p.message.slice(0, 30)}...</code>
                        <code className="signed-list__tag">{p.tag.slice(0, 16)}...</code>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="demo-steps" style={{ marginTop: '0.75rem' }}>
                  <h4 className="demo-steps__title">Your Forgery Attempt</h4>
                  <div className="control-group">
                    <label className="control-label">New message m* (not in list):</label>
                    <input className="control-input" value={forgeMsg} onChange={e => setForgeMsg(e.target.value)} placeholder="Type a new message..." spellCheck="false" />
                  </div>
                  <div className="control-group">
                    <label className="control-label">Forged tag t*:</label>
                    <input className="control-input" value={forgeTag} onChange={e => setForgeTag(e.target.value)} placeholder="Enter hex tag..." spellCheck="false" />
                  </div>
                  <button className="demo-btn" onClick={handleForgery}>⚔️ Submit Forgery</button>

                  <div className="cpa-score">
                    <div className="cpa-score__row">
                      <span>Attempts: <strong>{attempts}</strong></span>
                      <span>Successes: <strong className={successes > 0 ? 'cpa-score__adv--broken' : ''}>{successes}</strong></span>
                      <span className="cpa-score__adv">
                        {successes === 0 ? '✅ Secure (0 forgeries)' : '❌ BROKEN'}
                      </span>
                    </div>
                  </div>
                </div>

                {forgeryResults.length > 0 && (
                  <div className="demo-steps__list">
                    {forgeryResults.map((r, i) => (
                      <div key={i} className={`test-result ${r.accepted ? 'test-result--fail' : 'test-result--pass'}`}>
                        <div className="test-result__header">
                          <span className={`test-result__status ${r.accepted ? 'test-result__status--fail' : ''}`}>
                            {r.accepted ? '❌ FORGED' : '✅ REJECTED'}
                          </span>
                        </div>
                        <div className="test-result__detail">{r.reason}</div>
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {/* Length Extension Tab */}
        {subTab === 'lenext' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Length-Extension Attack on H(k ∥ m)</h3>
            <p className="demo-comparison__note" style={{ marginBottom: '0.5rem' }}>
              Naive MAC: t = H(k ∥ m). Attacker can extend to H(k ∥ m ∥ pad ∥ m') using only t.
            </p>
            <div className="control-group">
              <label className="control-label">Original message (max 16 chars):</label>
              <input className="control-input" value={lenExtMsg} onChange={e => setLenExtMsg(e.target.value)} spellCheck="false" maxLength={16} />
            </div>
            <div className="control-group">
              <label className="control-label">Attacker suffix:</label>
              <input className="control-input" value={lenExtSuffix} onChange={e => setLenExtSuffix(e.target.value)} spellCheck="false" maxLength={16} />
            </div>
            <button className="demo-btn" onClick={handleLenExt}>⚔️ Run Length-Extension Attack</button>

            {lenExtResult && (
              <div className="test-result test-result--fail">
                <div className="test-result__header">
                  <span className="test-result__status test-result__status--fail">❌ VULNERABLE</span>
                </div>
                <div className="test-result__detail">
                  <div><strong>Original:</strong> "{lenExtResult.originalMsg}"</div>
                  <div>Tag: <code>{lenExtResult.originalTagHex}</code></div>
                  <div style={{ marginTop: '0.3rem' }}><strong>Extended:</strong> "{lenExtResult.extendedMsg}"</div>
                  <div>Extended tag: <code>{lenExtResult.extendedTagHex}</code></div>
                  <div style={{ marginTop: '0.5rem', fontStyle: 'italic' }}>{lenExtResult.message}</div>
                </div>
              </div>
            )}
          </div>
        )}

        {/* MAC ⇒ PRF Test Tab */}
        {subTab === 'prftest' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">MAC ⇒ PRF (Backward Direction)</h3>
            <p className="demo-comparison__note" style={{ marginBottom: '0.5rem' }}>
              Query MAC on 100 random inputs and verify outputs pass χ² uniformity test.
            </p>
            <button className="demo-btn" onClick={handlePRFTest}>🧪 Run MAC-as-PRF Test</button>

            {prfTestResult && (
              <div className={`test-result ${prfTestResult.pass ? 'test-result--pass' : 'test-result--fail'}`}>
                <div className="test-result__header">
                  <span className={`test-result__status ${prfTestResult.pass ? '' : 'test-result__status--fail'}`}>
                    {prfTestResult.pass ? '✅ PASS' : '❌ FAIL'}
                  </span>
                  <span className="test-result__pvalue">χ² = {prfTestResult.chiSquared}</span>
                </div>
                <div className="test-result__detail">{prfTestResult.message}</div>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
