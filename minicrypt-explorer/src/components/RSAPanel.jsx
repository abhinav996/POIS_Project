import { useState, useMemo } from 'react';
import {
  rsaKeygen, rsaEncrypt, rsaDecrypt, msgToBigInt, bigIntToMsg,
  pkcs15Encrypt, pkcs15Decrypt, determinismAttack, bleichenbacherDemo,
  millerRabin, isPrime, genPrime, carmichaelDemo,
} from '../crypto/rsa.js';

/**
 * RSAPanel — PA#12 Interactive Demo
 * Textbook RSA, PKCS#1 v1.5, Determinism Attack, Miller-Rabin, Carmichael.
 */
export default function RSAPanel() {
  const [subTab, setSubTab] = useState('keygen'); // keygen | textbook | determinism | primality
  const [keyBits, setKeyBits] = useState(128);
  const [keys, setKeys] = useState(null);
  const [isGenerating, setIsGenerating] = useState(false);
  const [message, setMessage] = useState('yes');
  const [textbookResult, setTextbookResult] = useState(null);
  const [pkcsResult, setPkcsResult] = useState(null);
  const [detResult, setDetResult] = useState(null);
  const [primeInput, setPrimeInput] = useState('561');
  const [primeResult, setPrimeResult] = useState(null);
  const [carmResult, setCarmResult] = useState(null);
  const [genBits, setGenBits] = useState(32);
  const [genResult, setGenResult] = useState(null);

  const generateKeys = () => {
    setIsGenerating(true);
    setTimeout(() => {
      try {
        const k = rsaKeygen(keyBits);
        setKeys(k);
      } catch (e) {
        console.error('Keygen error:', e);
      }
      setIsGenerating(false);
    }, 50);
  };

  const runTextbook = () => {
    if (!keys) return;
    const mBig = msgToBigInt(message);
    if (mBig >= keys.pk.N) {
      setTextbookResult({ error: 'Message too large for modulus. Use shorter message or larger key.' });
      return;
    }
    const c = rsaEncrypt(keys.pk, mBig);
    const decBig = rsaDecrypt(keys.sk, c);
    const decMsg = bigIntToMsg(decBig);
    setTextbookResult({
      mHex: mBig.toString(16),
      cHex: c.toString(16),
      decHex: decBig.toString(16),
      decMsg,
      correct: mBig === decBig,
    });
  };

  const runPKCS = () => {
    if (!keys) return;
    try {
      const msgBytes = new Uint8Array([...message].map(c => c.charCodeAt(0)));
      const enc = pkcs15Encrypt(keys.pk, msgBytes);
      const dec = pkcs15Decrypt(keys.sk, enc.c);
      setPkcsResult({
        cHex: enc.c.toString(16).slice(0, 40) + '...',
        psHex: enc.psHex.slice(0, 24) + '...',
        decMsg: dec.message,
        valid: dec.valid,
        correct: dec.message === message,
      });
    } catch (e) {
      setPkcsResult({ error: e.message });
    }
  };

  const runDeterminism = () => {
    if (!keys) return;
    setDetResult(determinismAttack(keys.pk, keys.sk, message));
  };

  const testPrime = () => {
    try {
      const n = BigInt(primeInput);
      const result = millerRabin(n, 40);
      setPrimeResult({ n: primeInput, result, isPrime: result === 'PROBABLY_PRIME' });
    } catch {
      setPrimeResult({ n: primeInput, result: 'INVALID INPUT', isPrime: false });
    }
  };

  const runCarmichael = () => setCarmResult(carmichaelDemo());

  const runGenPrime = () => {
    setIsGenerating(true);
    setTimeout(() => {
      const result = genPrime(genBits);
      setGenResult({ prime: result.prime.toString(), candidates: result.candidates, bits: genBits });
      setIsGenerating(false);
    }, 50);
  };

  const fmt = (v) => {
    if (typeof v === 'bigint') {
      const s = v.toString(16);
      return s.length > 32 ? s.slice(0, 16) + '...' + s.slice(-8) : s;
    }
    return String(v);
  };

  return (
    <section className="demo-panel" id="rsa-panel">
      <div className="demo-panel__header demo-panel__header--pa4">
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa demo-panel__badge-pa--4">PA#12</span>
          Textbook RSA & PKCS#1 v1.5
        </h2>
      </div>
      <div className="demo-panel__body">
        <div className="mode-tabs">
          <button className={`mode-tab ${subTab === 'keygen' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('keygen')}>🔑 Keygen</button>
          <button className={`mode-tab ${subTab === 'textbook' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('textbook')}>📝 Encrypt/Decrypt</button>
          <button className={`mode-tab ${subTab === 'determinism' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('determinism')}>⚠️ Determinism</button>
          <button className={`mode-tab ${subTab === 'primality' ? 'mode-tab--active' : ''}`} onClick={() => setSubTab('primality')}>🔬 Primality</button>
        </div>

        {/* Keygen */}
        {subTab === 'keygen' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">RSA Key Generation</h3>
            <div className="control-group">
              <label className="control-label">Modulus bits:</label>
              <div className="birthday-slider-row">
                <input type="range" min="64" max="512" step="32" value={keyBits}
                  onChange={e => setKeyBits(parseInt(e.target.value))} className="birthday-slider" />
                <span className="birthday-slider__value">{keyBits} bits</span>
              </div>
            </div>
            <button className="demo-btn" onClick={generateKeys} disabled={isGenerating}>
              {isGenerating ? '⏳ Generating...' : '🔑 Generate RSA Keys'}
            </button>

            {keys && (
              <div className="rsa-keys">
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">p</span>
                  <code className="demo-step-mini__hex">{fmt(keys.p)}</code>
                </div>
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">q</span>
                  <code className="demo-step-mini__hex">{fmt(keys.q)}</code>
                </div>
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">N = p·q</span>
                  <code className="demo-step-mini__hex">{fmt(keys.N)}</code>
                </div>
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">e</span>
                  <code className="demo-step-mini__hex">{keys.e.toString()}</code>
                </div>
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">d = e⁻¹ mod φ(N)</span>
                  <code className="demo-step-mini__hex">{fmt(keys.d)}</code>
                </div>
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">dp, dq (CRT)</span>
                  <code className="demo-step-mini__hex">{fmt(keys.dp)}, {fmt(keys.dq)}</code>
                </div>
                <div className="demo-step-mini">
                  <span className="demo-step-mini__label">Gen time</span>
                  <code className="demo-step-mini__hex">{keys.genTimeMs} ms ({keys.pCandidates}+{keys.qCandidates} candidates)</code>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Encrypt/Decrypt */}
        {subTab === 'textbook' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">RSA Encrypt & Decrypt</h3>
            {!keys && <p className="demo-comparison__note">⚠️ Generate keys first in the Keygen tab.</p>}
            {keys && (
              <>
                <div className="control-group">
                  <label className="control-label">Message:</label>
                  <input className="control-input" value={message} onChange={e => setMessage(e.target.value)} />
                </div>
                <div className="demo-controls-row">
                  <button className="demo-btn" onClick={runTextbook}>📝 Textbook RSA</button>
                  <button className="demo-btn demo-btn--secondary" onClick={runPKCS}>🔒 PKCS#1 v1.5</button>
                </div>

                {textbookResult && !textbookResult.error && (
                  <div className={`test-result ${textbookResult.correct ? 'test-result--pass' : 'test-result--fail'}`}>
                    <div className="test-result__header">
                      <span className="test-result__status">Textbook RSA</span>
                      <span className="test-result__pvalue">{textbookResult.correct ? '✅ Correct' : '❌ Failed'}</span>
                    </div>
                    <div className="test-result__detail">
                      <div>M (hex): <code>{textbookResult.mHex}</code></div>
                      <div>C = M^e mod N: <code>{textbookResult.cHex.slice(0, 40)}{textbookResult.cHex.length > 40 ? '...' : ''}</code></div>
                      <div>Dec: <code>{textbookResult.decMsg}</code></div>
                    </div>
                  </div>
                )}
                {textbookResult?.error && (
                  <div className="test-result test-result--fail">
                    <div className="test-result__detail">{textbookResult.error}</div>
                  </div>
                )}

                {pkcsResult && !pkcsResult.error && (
                  <div className={`test-result ${pkcsResult.correct ? 'test-result--pass' : 'test-result--fail'}`} style={{ marginTop: '0.5rem' }}>
                    <div className="test-result__header">
                      <span className="test-result__status">PKCS#1 v1.5</span>
                      <span className="test-result__pvalue">{pkcsResult.correct ? '✅ Correct' : '❌ Failed'}</span>
                    </div>
                    <div className="test-result__detail">
                      <div>C (hex): <code>{pkcsResult.cHex}</code></div>
                      <div>PS (random pad): <code>{pkcsResult.psHex}</code></div>
                      <div>Dec: <code>{pkcsResult.decMsg}</code></div>
                    </div>
                  </div>
                )}
                {pkcsResult?.error && (
                  <div className="test-result test-result--fail" style={{ marginTop: '0.5rem' }}>
                    <div className="test-result__detail">{pkcsResult.error}</div>
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {/* Determinism Attack */}
        {subTab === 'determinism' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Determinism Attack — Textbook RSA vs PKCS#1 v1.5</h3>
            {!keys && <p className="demo-comparison__note">⚠️ Generate keys first in the Keygen tab.</p>}
            {keys && (
              <>
                <div className="control-group">
                  <label className="control-label">Message (e.g. a vote "yes" or "no"):</label>
                  <input className="control-input" value={message} onChange={e => setMessage(e.target.value)} />
                </div>
                <button className="demo-btn" onClick={runDeterminism}>⚠️ Encrypt Twice</button>

                {detResult && !detResult.error && (
                  <div className="mall-comparison" style={{ marginTop: '0.5rem' }}>
                    <div className="mall-side mall-side--malleable">
                      <h4 className="mall-side__title">❌ Textbook RSA</h4>
                      <div className="mall-side__detail">
                        <div>C₁: <code>{detResult.textbook.c1}</code></div>
                        <div>C₂: <code>{detResult.textbook.c2}</code></div>
                        <div className={`mall-side__verdict ${detResult.textbook.identical ? 'mall-side__verdict--fail' : 'mall-side__verdict--pass'}`}>
                          {detResult.textbook.note}
                        </div>
                      </div>
                    </div>
                    <div className="mall-side mall-side--secure">
                      <h4 className="mall-side__title">✅ PKCS#1 v1.5</h4>
                      <div className="mall-side__detail">
                        <div>C₁: <code>{detResult.pkcs15.c1}</code></div>
                        <div>C₂: <code>{detResult.pkcs15.c2}</code></div>
                        {!detResult.pkcs15.tooSmall && <div>PS₁: <code>{detResult.pkcs15.ps1}</code></div>}
                        {!detResult.pkcs15.tooSmall && <div>PS₂: <code>{detResult.pkcs15.ps2}</code></div>}
                        <div className={`mall-side__verdict ${detResult.pkcs15.identical ? 'mall-side__verdict--fail' : 'mall-side__verdict--pass'}`}>
                          {detResult.pkcs15.note}
                        </div>
                      </div>
                    </div>
                  </div>
                )}
                {detResult?.error && (
                  <div className="test-result test-result--fail" style={{ marginTop: '0.5rem' }}>
                    <div className="test-result__detail">{detResult.error}</div>
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {/* Primality Testing (PA#13 embedded) */}
        {subTab === 'primality' && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Miller-Rabin Primality Testing (PA#13)</h3>

            <div className="control-group">
              <label className="control-label">Test a number:</label>
              <input className="control-input" value={primeInput} onChange={e => setPrimeInput(e.target.value)} />
            </div>
            <div className="demo-controls-row">
              <button className="demo-btn" onClick={testPrime}>🔬 Miller-Rabin Test</button>
              <button className="demo-btn demo-btn--secondary" onClick={runCarmichael}>🃏 Carmichael Demo (561)</button>
            </div>

            {primeResult && (
              <div className={`test-result ${primeResult.isPrime ? 'test-result--pass' : 'test-result--fail'}`}>
                <div className="test-result__header">
                  <span className={`test-result__status ${primeResult.isPrime ? '' : 'test-result__status--fail'}`}>
                    {primeResult.result}
                  </span>
                  <span className="test-result__pvalue">n = {primeResult.n}</span>
                </div>
              </div>
            )}

            {carmResult && (
              <div className="test-result test-result--pass" style={{ marginTop: '0.5rem' }}>
                <div className="test-result__header">
                  <span className="test-result__status">Carmichael: n = {carmResult.n}</span>
                </div>
                <div className="test-result__detail">
                  <div>Fermat passes: {carmResult.fermatPasses}/{carmResult.fermatResults.length} bases</div>
                  <div>Miller-Rabin: <strong>{carmResult.millerRabinResult}</strong></div>
                  <div style={{ fontStyle: 'italic', marginTop: '0.2rem' }}>{carmResult.note}</div>
                </div>
              </div>
            )}

            <div style={{ marginTop: '0.75rem' }}>
              <h4 className="demo-steps__title">Prime Generation</h4>
              <div className="control-group">
                <label className="control-label">Bit length:</label>
                <div className="birthday-slider-row">
                  <input type="range" min="16" max="128" step="16" value={genBits}
                    onChange={e => setGenBits(parseInt(e.target.value))} className="birthday-slider" />
                  <span className="birthday-slider__value">{genBits} bits</span>
                </div>
              </div>
              <button className="demo-btn" onClick={runGenPrime} disabled={isGenerating}>
                {isGenerating ? '⏳ Searching...' : '🎲 Generate Prime'}
              </button>

              {genResult && (
                <div className="demo-step-mini" style={{ marginTop: '0.3rem' }}>
                  <span className="demo-step-mini__label">Prime ({genResult.bits}-bit)</span>
                  <code className="demo-step-mini__hex">{genResult.prime.length > 30 ? genResult.prime.slice(0, 20) + '...' : genResult.prime} ({genResult.candidates} candidates tested)</code>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
