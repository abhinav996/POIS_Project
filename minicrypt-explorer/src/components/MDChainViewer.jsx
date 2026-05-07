import { useState, useMemo } from 'react';
import { merkleDamgard, toyCompress, toyHash, collisionPropagationDemo, mdPad, bytesToHexLocal } from '../crypto/merkleDamgard.js';

/**
 * MDChainViewer — PA#7 Interactive Demo
 * "Merkle-Damgård Chain Viewer" — shows block splitting, padding, and chain animation.
 */
export default function MDChainViewer() {
  const [message, setMessage] = useState('Hello, Merkle-Damgård!');
  const [showCollision, setShowCollision] = useState(false);
  const [collisionResult, setCollisionResult] = useState(null);

  const blockSize = 8;  // toy: 8 bytes
  const stateSize = 4;  // toy: 4 bytes output

  const hashResult = useMemo(() => {
    try { return toyHash(message); } catch { return null; }
  }, [message]);

  // Show padded message
  const paddedBytes = useMemo(() => {
    try {
      const msgBytes = typeof message === 'string'
        ? new Uint8Array([...message].map(c => c.charCodeAt(0)))
        : message;
      return mdPad(msgBytes, blockSize);
    } catch { return null; }
  }, [message]);

  const handleCollision = () => {
    const result = collisionPropagationDemo();
    setCollisionResult(result);
    setShowCollision(true);
  };

  return (
    <section className="demo-panel" id="md-chain-viewer">
      <div className="demo-panel__header demo-panel__header--pa1">
        <h2 className="demo-panel__title">
          <span className="demo-panel__badge-pa">PA#7</span>
          Merkle-Damgård Chain Viewer
        </h2>
      </div>
      <div className="demo-panel__body">
        {/* Message Input */}
        <div className="control-group">
          <label className="control-label">Message (arbitrary length):</label>
          <input className="control-input" value={message} onChange={e => setMessage(e.target.value)} spellCheck="false" />
        </div>

        {/* Padding Display */}
        {paddedBytes && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">MD-Strengthening Padding</h3>
            <div className="demo-step-mini">
              <span className="demo-step-mini__label">Original</span>
              <code className="demo-step-mini__hex">{message.length} bytes</code>
            </div>
            <div className="demo-step-mini">
              <span className="demo-step-mini__label">Padded</span>
              <code className="demo-step-mini__hex">{paddedBytes.length} bytes ({paddedBytes.length / blockSize} blocks × {blockSize}B)</code>
            </div>
            <div className="demo-step-mini">
              <span className="demo-step-mini__label">Hex</span>
              <code className="demo-step-mini__hex" style={{ fontSize: '0.65rem' }}>{bytesToHexLocal(paddedBytes)}</code>
            </div>
          </div>
        )}

        {/* Block Display + Chain Animation */}
        {hashResult && (
          <div className="demo-steps">
            <h3 className="demo-steps__title">
              Chain Animation — {hashResult.blocks} block{hashResult.blocks > 1 ? 's' : ''}
            </h3>
            <div className="md-chain">
              {/* IV */}
              <div className="md-chain__node md-chain__node--iv">
                <span className="md-chain__label">IV = 0^n</span>
                <code className="md-chain__hex">{'0'.repeat(stateSize * 2)}</code>
              </div>

              {hashResult.intermediates.map((step, i) => (
                <div key={i} className="md-chain__step">
                  <span className="md-chain__arrow">→</span>

                  {/* Block */}
                  <div className="md-chain__block">
                    <span className="md-chain__block-label">M{i + 1}</span>
                    <code className="md-chain__block-hex">{step.blockHex}</code>
                  </div>

                  <span className="md-chain__op">h(z{i}, M{i + 1})</span>

                  {/* Chaining value */}
                  <div className={`md-chain__node ${i === hashResult.blocks - 1 ? 'md-chain__node--final' : ''}`}>
                    <span className="md-chain__label">z{i + 1}</span>
                    <code className="md-chain__hex">{step.chainHex}</code>
                  </div>
                </div>
              ))}
            </div>

            {/* Final Digest */}
            <div className="demo-output">
              <h3 className="demo-output__title">H(M) = z{hashResult.blocks}</h3>
              <div className="demo-output__hex-box demo-output__hex-box--highlight">
                <code>{hashResult.digestHex}</code>
              </div>
            </div>
          </div>
        )}

        {/* Collision Propagation Demo */}
        <div className="demo-controls-row">
          <button className="demo-btn demo-btn--secondary" onClick={handleCollision}>
            💥 Collision Propagation Demo
          </button>
        </div>

        {showCollision && collisionResult && (
          <div className={`test-result ${collisionResult.collisionFound ? 'test-result--pass' : 'test-result--fail'}`}>
            <div className="test-result__header">
              <span className="test-result__status">
                {collisionResult.collisionFound ? '✅ Collision Found' : '❌ No Collision'}
              </span>
            </div>
            <div className="test-result__detail">
              {collisionResult.collisionFound && (
                <>
                  <div>Input 1: <code>{collisionResult.input1}</code></div>
                  <div>Input 2: <code>{collisionResult.input2}</code></div>
                  <div>h(input) = <code>{collisionResult.compressOutput}</code></div>
                  <div>H(input1) = <code>{collisionResult.hash1}</code></div>
                  <div>H(input2) = <code>{collisionResult.hash2}</code></div>
                  <div style={{ marginTop: '0.3rem', fontStyle: 'italic' }}>{collisionResult.message}</div>
                </>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
