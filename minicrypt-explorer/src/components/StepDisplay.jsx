/**
 * StepDisplay — Renders a single reduction step
 * Shows function name, input/output hex, and stub badge if not implemented.
 */
export default function StepDisplay({ step, index }) {
  const isStub = !step.implemented;
  const isUnsupported = step.isUnsupported;

  return (
    <div
      className={`step-card ${isStub ? 'step-card--stub' : 'step-card--live'} ${isUnsupported ? 'step-card--unsupported' : ''}`}
      id={`step-${index}`}
    >
      <div className="step-card__header">
        <span className="step-card__index">{index + 1}</span>
        <span className="step-card__label">{step.label}</span>
        {!isStub && !isUnsupported && (
          <span className="step-card__badge step-card__badge--live">
            ✓ Live (PA#{step.paNumber})
          </span>
        )}
        {isStub && !isUnsupported && (
          <span className="step-card__badge">
            ⚠ Not implemented yet (due: PA#{step.paNumber})
          </span>
        )}
        {isUnsupported && (
          <span className="step-card__badge step-card__badge--error">
            ✗ Unsupported
          </span>
        )}
      </div>

      {!isUnsupported && (
        <div className="step-card__body">
          <div className="step-card__row">
            <span className="step-card__key">Function:</span>
            <code className="step-card__value">{step.functionName}</code>
          </div>
          <div className="step-card__row">
            <span className="step-card__key">Input:</span>
            <code className="step-card__value step-card__hex">{step.inputHex}</code>
          </div>
          <div className="step-card__row">
            <span className="step-card__key">Output:</span>
            <code className="step-card__value step-card__hex step-card__hex--output">{step.outputHex}</code>
          </div>
          {step.theorem && (
            <div className="step-card__row">
              <span className="step-card__key">Theorem:</span>
              <span className="step-card__value step-card__theorem">{step.theorem}</span>
            </div>
          )}
        </div>
      )}

      {isUnsupported && (
        <div className="step-card__body">
          <p className="step-card__unsupported-msg">
            This reduction is not available with the current foundation.
            Try switching the foundation or choosing a different primitive.
          </p>
        </div>
      )}
    </div>
  );
}
