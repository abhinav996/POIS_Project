import { useState, useMemo } from 'react';
import { ggmPRFWithSteps, buildGGMTree, aesPRF, distinguishingGame } from '../crypto/prf.js';

/**
 * GGMTreeView — PA#2 Interactive Demo
 * "GGM Tree Visualiser" panel
 */
export default function GGMTreeView() {
  const [keyHex, setKeyHex] = useState('deadbeefcafebabe');
  const [queryBits, setQueryBits] = useState('1011');
  const [prgType, setPrgType] = useState('AES');
  const [showGame, setShowGame] = useState(false);
  const [gameResult, setGameResult] = useState(null);

  const depth = queryBits.replace(/[^01]/g, '').length;
  const cleanQuery = queryBits.replace(/[^01]/g, '');

  // GGM PRF evaluation with path trace
  const prfResult = useMemo(() => {
    if (!keyHex || !cleanQuery || cleanQuery.length === 0) return null;
    try {
      return ggmPRFWithSteps(keyHex, cleanQuery, prgType);
    } catch { return null; }
  }, [keyHex, cleanQuery, prgType]);

  // Build tree for visualization (cap at depth 4 for display)
  const displayDepth = Math.min(depth, 4);
  const tree = useMemo(() => {
    if (!keyHex || displayDepth === 0) return null;
    try {
      return buildGGMTree(keyHex, displayDepth, prgType);
    } catch { return null; }
  }, [keyHex, displayDepth, prgType]);

  // AES plug-in comparison
  const aesResult = useMemo(() => {
    if (!keyHex || !cleanQuery) return null;
    try {
      // Convert query bits to hex for AES input
      const padded = cleanQuery.padEnd(128, '0');
      let hex = '';
      for (let i = 0; i < padded.length; i += 4) {
        hex += parseInt(padded.substr(i, 4), 2).toString(16);
      }
      return aesPRF(keyHex, hex);
    } catch { return null; }
  }, [keyHex, cleanQuery]);

  const handleDistinguishingGame = () => {
    const result = distinguishingGame(100, 'AES');
    setGameResult(result);
    setShowGame(true);
  };

  // Determine which nodes are on the active path
  const activePath = new Set();
  if (prfResult?.path) {
    // Build path prefixes
    let prefix = '';
    activePath.add('');
    for (let i = 0; i < cleanQuery.length && i < displayDepth; i++) {
      prefix += cleanQuery[i];
      activePath.add(prefix);
    }
  }

  return (
    <section className="demo-panel" id="ggm-tree-view">
      <div className="demo-panel__header demo-panel__header--pa2">
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa demo-panel__badge-pa--2">PA#2</span>
          GGM Tree Visualiser
        </h2>
        <div className="toggle-group toggle-group--small">
          <button
            className={`toggle-btn toggle-btn--sm ${prgType === 'AES' ? 'toggle-btn--active' : ''}`}
            onClick={() => setPrgType('AES')}
          >AES PRG</button>
          <span className="toggle-divider">/</span>
          <button
            className={`toggle-btn toggle-btn--sm ${prgType === 'DLP' ? 'toggle-btn--active' : ''}`}
            onClick={() => setPrgType('DLP')}
          >DLP PRG</button>
        </div>
      </div>

      <div className="demo-panel__body">
        {/* Controls */}
        <div className="demo-controls-row">
          <div className="control-group" style={{ flex: 1 }}>
            <label className="control-label" htmlFor="ggm-key">Key k (hex):</label>
            <input
              id="ggm-key"
              className="control-input"
              type="text"
              value={keyHex}
              onChange={(e) => setKeyHex(e.target.value)}
              spellCheck="false"
            />
          </div>
          <div className="control-group" style={{ flex: 1 }}>
            <label className="control-label" htmlFor="ggm-query">Query x (bits, ≤8):</label>
            <input
              id="ggm-query"
              className="control-input"
              type="text"
              value={queryBits}
              onChange={(e) => setQueryBits(e.target.value.replace(/[^01]/g, '').slice(0, 8))}
              placeholder="e.g. 1011"
              spellCheck="false"
              maxLength={8}
            />
          </div>
        </div>

        {/* Tree Visualization */}
        {tree && displayDepth > 0 && (
          <div className="ggm-tree">
            <h3 className="demo-steps__title">
              GGM Binary Tree (depth {displayDepth})
            </h3>
            <div className="ggm-tree__container">
              {tree.map((level, d) => (
                <div key={d} className="ggm-tree__level">
                  {level.map((node) => {
                    const isActive = activePath.has(node.bits);
                    const isLeaf = d === tree.length - 1;
                    return (
                      <div
                        key={node.bits || 'root'}
                        className={`ggm-node ${isActive ? 'ggm-node--active' : 'ggm-node--inactive'} ${isLeaf ? 'ggm-node--leaf' : ''}`}
                        title={node.hex}
                      >
                        <span className="ggm-node__bits">
                          {d === 0 ? 'k' : node.bits}
                        </span>
                        <code className="ggm-node__hex">
                          {node.hex.slice(0, 8)}...
                        </code>
                        {isLeaf && isActive && (
                          <span className="ggm-node__label">
                            F_k({node.bits})
                          </span>
                        )}
                      </div>
                    );
                  })}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Path Trace */}
        {prfResult && prfResult.path && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">Path: k → F_k({cleanQuery})</h3>
            <div className="demo-steps__list">
              {prfResult.path.map((step, i) => (
                <div key={i} className="demo-step-mini demo-step-mini--path">
                  <span className="demo-step-mini__depth">d={step.depth}</span>
                  <span className="demo-step-mini__label">{step.label}</span>
                  <code className="demo-step-mini__hex">{step.hex.slice(0, 24)}...</code>
                  {step.bit !== null && (
                    <span className={`demo-step-mini__bit demo-step-mini__bit--${step.bit === '0' ? 'left' : 'right'}`}>
                      G_{step.bit} ({step.side})
                    </span>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Output */}
        {prfResult && (
          <div className="demo-output">
            <h3 className="demo-output__title">
              F<sub>k</sub>({cleanQuery}) =
            </h3>
            <div className="demo-output__hex-box demo-output__hex-box--highlight">
              <code>{prfResult.output}</code>
            </div>
          </div>
        )}

        {/* AES Plug-in Comparison */}
        {aesResult && (
          <div className="demo-comparison">
            <h3 className="demo-steps__title">AES Plug-in Comparison</h3>
            <div className="demo-comparison__row">
              <span className="demo-comparison__label">GGM PRF:</span>
              <code className="demo-comparison__value">{prfResult?.output?.slice(0, 32)}...</code>
            </div>
            <div className="demo-comparison__row">
              <span className="demo-comparison__label">AES PRF:</span>
              <code className="demo-comparison__value">{aesResult.slice(0, 32)}</code>
            </div>
            <p className="demo-comparison__note">
              Both produce pseudorandom outputs indistinguishable from random. 
              Either can serve as a drop-in PRF for downstream PAs.
            </p>
          </div>
        )}

        {/* Distinguishing Game */}
        <button className="demo-btn demo-btn--secondary" onClick={handleDistinguishingGame}>
          🎯 Run PRF Distinguishing Game (q=100)
        </button>

        {showGame && gameResult && (
          <div className={`test-result ${gameResult.indistinguishable ? 'test-result--pass' : 'test-result--fail'}`}>
            <div className="test-result__header">
              <span className={`test-result__status ${gameResult.indistinguishable ? '' : 'test-result__status--fail'}`}>
                {gameResult.indistinguishable ? '✅ INDISTINGUISHABLE' : '❌ DISTINGUISHABLE'}
              </span>
              <span className="test-result__pvalue">χ² = {gameResult.chiSquared}</span>
            </div>
            <div className="test-result__detail">{gameResult.message}</div>
          </div>
        )}
      </div>
    </section>
  );
}
