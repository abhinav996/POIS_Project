import { useState, useMemo } from 'react';
import { createPRG } from '../crypto/prg.js';
import { bytesToHex } from '../crypto/aes.js';
import { runAllTests } from '../crypto/stats.js';

/**
 * PRGViewer — PA#1 Interactive Demo
 * "Live PRG Output Viewer" panel
 */
export default function PRGViewer() {
  const [seedHex, setSeedHex] = useState('a3f2e1d0c9b8a7f6');
  const [outputLen, setOutputLen] = useState(32);
  const [prgType, setPrgType] = useState('AES');
  const [testResults, setTestResults] = useState(null);
  const [showTests, setShowTests] = useState(false);

  const prg = useMemo(() => createPRG(prgType), [prgType]);

  const result = useMemo(() => {
    if (!seedHex) return null;
    try {
      return prg.generateWithSteps(seedHex, outputLen);
    } catch (e) {
      return { error: e.message };
    }
  }, [prg, seedHex, outputLen]);

  const handleRunTests = () => {
    if (!result || !result.output) return;
    const tests = runAllTests(result.output);
    setTestResults(tests);
    setShowTests(true);
  };

  const onesCount = result?.output
    ? Array.from(result.output).reduce((sum, b) => {
        let bits = 0;
        for (let i = 0; i < 8; i++) if (b & (1 << i)) bits++;
        return sum + bits;
      }, 0)
    : 0;
  const totalBits = result?.output ? result.output.length * 8 : 1;
  const onesRatio = onesCount / totalBits;

  return (
    <section className="demo-panel" id="prg-viewer">
      <div className="demo-panel__header demo-panel__header--pa1">
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa">PA#1</span>
          Live PRG Output Viewer
        </h2>
        <div className="toggle-group toggle-group--small">
          <button
            className={`toggle-btn toggle-btn--sm ${prgType === 'AES' ? 'toggle-btn--active' : ''}`}
            onClick={() => setPrgType('AES')}
          >AES-CTR</button>
          <span className="toggle-divider">/</span>
          <button
            className={`toggle-btn toggle-btn--sm ${prgType === 'DLP' ? 'toggle-btn--active' : ''}`}
            onClick={() => setPrgType('DLP')}
          >HILL (DLP)</button>
        </div>
      </div>

      <div className="demo-panel__body">
        {/* Seed Input */}
        <div className="control-group">
          <label className="control-label" htmlFor="prg-seed">Seed (hex):</label>
          <input
            id="prg-seed"
            className="control-input"
            type="text"
            value={seedHex}
            onChange={(e) => setSeedHex(e.target.value)}
            placeholder="16 bytes hex..."
            spellCheck="false"
          />
        </div>

        {/* Output Length Slider */}
        <div className="control-group">
          <label className="control-label" htmlFor="prg-length">
            Output length: <strong>{outputLen} bytes</strong> ({outputLen * 8} bits)
          </label>
          <input
            id="prg-length"
            className="slider"
            type="range"
            min="8"
            max="256"
            step="8"
            value={outputLen}
            onChange={(e) => setOutputLen(Number(e.target.value))}
          />
          <div className="slider-labels">
            <span>8B</span><span>128B</span><span>256B</span>
          </div>
        </div>

        {/* Intermediate Steps */}
        {result && result.steps && result.steps.length > 0 && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Intermediate Steps</h3>
            <div className="demo-steps__list">
              {result.steps.slice(0, 6).map((step, i) => (
                <div key={i} className="demo-step-mini">
                  <span className="demo-step-mini__label">{step.label}</span>
                  <code className="demo-step-mini__hex">{step.outputHex?.slice(0, 24)}...</code>
                  {step.bit !== undefined && (
                    <span className="demo-step-mini__bit">b={step.bit}</span>
                  )}
                </div>
              ))}
              {result.steps.length > 6 && (
                <div className="demo-step-mini demo-step-mini--more">
                  +{result.steps.length - 6} more steps...
                </div>
              )}
            </div>
          </div>
        )}

        {/* Live Output */}
        {result && result.outputHex && (
          <div className="demo-output">
            <h3 className="demo-output__title">G(s) = PRG Output</h3>
            <div className="demo-output__hex-box">
              <code>{result.outputHex}</code>
            </div>
          </div>
        )}

        {/* Bit Ratio Bar */}
        {result && result.output && (
          <div className="bit-ratio">
            <div className="bit-ratio__bar">
              <div
                className="bit-ratio__fill"
                style={{ width: `${onesRatio * 100}%` }}
              />
            </div>
            <div className="bit-ratio__labels">
              <span>0s: {totalBits - onesCount} ({((1 - onesRatio) * 100).toFixed(1)}%)</span>
              <span className="bit-ratio__target">Target: 50%</span>
              <span>1s: {onesCount} ({(onesRatio * 100).toFixed(1)}%)</span>
            </div>
          </div>
        )}

        {/* Randomness Test Button */}
        <button className="demo-btn" onClick={handleRunTests} id="prg-test-btn">
          🎲 Run Randomness Tests (NIST SP 800-22)
        </button>

        {/* Test Results */}
        {showTests && testResults && (
          <div className="test-results">
            <h3 className="test-results__title">Statistical Test Results</h3>
            {testResults.map((t, i) => (
              <div key={i} className={`test-result ${t.pass ? 'test-result--pass' : 'test-result--fail'}`}>
                <div className="test-result__header">
                  <span className={`test-result__status ${t.pass ? '' : 'test-result__status--fail'}`}>
                    {t.pass ? '✅ PASS' : '❌ FAIL'}
                  </span>
                  <span className="test-result__name">{t.name}</span>
                  <span className="test-result__pvalue">p = {t.pValue}</span>
                </div>
                <div className="test-result__detail">{t.detail}</div>
              </div>
            ))}
          </div>
        )}

        {result && result.error && (
          <div className="chain-message chain-message--warning">
            <span className="chain-message__icon">⚠️</span> {result.error}
          </div>
        )}
      </div>
    </section>
  );
}
