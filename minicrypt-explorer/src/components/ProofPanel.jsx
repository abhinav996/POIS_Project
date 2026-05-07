import { useState, useMemo } from 'react';
import { PRIMITIVES } from '../crypto/primitives.js';
import { buildProofSummary } from '../crypto/reductionGraph.js';

/**
 * ProofPanel — Tier 3 Bottom Panel
 * Collapsible box showing the full reduction chain,
 * theorem names, security claims, and PA numbers.
 */
export default function ProofPanel({
  foundationType,
  sourcePrimitive,
  targetPrimitive,
  direction,
}) {
  const [isOpen, setIsOpen] = useState(false);

  const proof = useMemo(() => {
    if (!sourcePrimitive || !targetPrimitive || sourcePrimitive === targetPrimitive) {
      return null;
    }
    return buildProofSummary(foundationType, sourcePrimitive, targetPrimitive, direction);
  }, [foundationType, sourcePrimitive, targetPrimitive, direction]);

  const toggleOpen = () => setIsOpen((prev) => !prev);

  return (
    <section className="proof-panel" id="proof-panel">
      <button
        className={`proof-panel__toggle ${isOpen ? 'proof-panel__toggle--open' : ''}`}
        onClick={toggleOpen}
        id="proof-toggle-btn"
      >
        <span className={`proof-panel__chevron ${isOpen ? 'proof-panel__chevron--open' : ''}`}>
          ▶
        </span>
        <span className="proof-panel__toggle-text">
          Reduction Chain Summary
        </span>
        {proof && proof.supported && (
          <span className="proof-panel__chain-preview">
            {proof.fullChain}
          </span>
        )}
      </button>

      <div className={`proof-panel__content ${isOpen ? 'proof-panel__content--open' : ''}`}>
        {!proof && (
          <div className="proof-panel__empty">
            Select different source and target primitives to see the reduction chain.
          </div>
        )}

        {proof && !proof.supported && (
          <div className="proof-panel__unsupported">
            <p className="proof-panel__error-icon">✗</p>
            <p>{proof.message}</p>
          </div>
        )}

        {proof && proof.supported && (
          <>
            {/* Full Chain */}
            <div className="proof-section">
              <h3 className="proof-section__title">Full Reduction Chain</h3>
              <div className="proof-chain-display">
                <code>{proof.fullChain}</code>
              </div>
            </div>

            {/* Leg 1 */}
            <div className="proof-section">
              <h3 className="proof-section__title">
                Leg 1 — Foundation → Source (under the hood)
              </h3>
              <div className="proof-leg">
                <code>{proof.leg1}</code>
              </div>
            </div>

            {/* Leg 2 */}
            <div className="proof-section">
              <h3 className="proof-section__title">
                Leg 2 — Source → Target (visible reduction)
              </h3>
              <div className="proof-leg">
                <code>{proof.leg2}</code>
              </div>
            </div>

            {/* Theorem Steps */}
            {proof.theorems.length > 0 && (
              <div className="proof-section">
                <h3 className="proof-section__title">Theorems & Security Claims</h3>
                <div className="proof-theorems">
                  {proof.theorems.map((t, i) => (
                    <div key={i} className="proof-theorem-card">
                      <div className="proof-theorem-card__step">
                        <span className="proof-theorem-card__badge">Step {i + 1}</span>
                        <span className="proof-theorem-card__pair">{t.step}</span>
                        <span className="proof-theorem-card__pa">PA#{t.paNumber}</span>
                      </div>
                      <div className="proof-theorem-card__name">
                        <strong>Theorem:</strong> {t.theorem}
                      </div>
                      <div className="proof-theorem-card__security">
                        <strong>Security:</strong> {t.securityClaim}
                      </div>
                      {t.construction && (
                        <div className="proof-theorem-card__construction">
                          <strong>Construction:</strong>{' '}
                          <code>{t.construction}</code>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Overall security */}
            <div className="proof-section">
              <h3 className="proof-section__title">Security Reduction Summary</h3>
              <div className="proof-security-summary">
                <pre>{proof.securityChain}</pre>
              </div>
              <p className="proof-note">
                <em>All intermediate values shown above are stub outputs for PA#0.
                Real outputs from your PA#1–#6 implementations will replace them.</em>
              </p>
            </div>
          </>
        )}
      </div>
    </section>
  );
}
