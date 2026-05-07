import { useMemo } from 'react';
import { PRIMITIVES, PRIMITIVE_IDS } from '../crypto/primitives.js';
import StepDisplay from './StepDisplay.jsx';

/**
 * BuildPanel — Column 1
 * "Build Source Primitive from Foundation"
 *
 * Given a Foundation and a target source primitive A,
 * computes and displays the full chain Foundation → A.
 */
export default function BuildPanel({
  foundation,
  sourcePrimitive,
  onSourceChange,
  inputKey,
  onInputKeyChange,
}) {
  // Build the chain from foundation to source primitive
  const chainResult = useMemo(() => {
    if (!foundation || !sourcePrimitive) return null;
    return foundation.buildChain(sourcePrimitive, inputKey);
  }, [foundation, sourcePrimitive, inputKey]);

  return (
    <section className="panel build-panel" id="build-panel">
      <div className="panel__header panel__header--build">
        <h2 className="panel__title">
          <span className="panel__title-icon">🔧</span>
          Column 1: Build Source Primitive from Foundation
        </h2>
      </div>

      <div className="panel__controls">
        <div className="control-group">
          <label className="control-label" htmlFor="source-select">
            Source primitive A:
          </label>
          <select
            id="source-select"
            className="control-select"
            value={sourcePrimitive}
            onChange={(e) => onSourceChange(e.target.value)}
          >
            {PRIMITIVE_IDS.map((pid) => (
              <option key={pid} value={pid}>
                {PRIMITIVES[pid].shortName} — {PRIMITIVES[pid].name}
              </option>
            ))}
          </select>
        </div>

        <div className="control-group">
          <label className="control-label" htmlFor="input-key">
            Input seed / key (hex):
          </label>
          <input
            id="input-key"
            className="control-input"
            type="text"
            placeholder="a3f2e1d0c9b8a7f6..."
            value={inputKey}
            onChange={(e) => onInputKeyChange(e.target.value)}
            spellCheck="false"
          />
        </div>
      </div>

      <div className="panel__chain">
        <div className="chain-header">
          <span className="chain-header__foundation">{foundation?.label}</span>
          <span className="chain-header__arrow">→</span>
          <span className="chain-header__target" style={{ color: PRIMITIVES[sourcePrimitive]?.color }}>
            {PRIMITIVES[sourcePrimitive]?.shortName}
          </span>
        </div>

        {chainResult && chainResult.steps.length > 0 ? (
          <div className="chain-steps">
            {chainResult.steps.map((step, i) => (
              <StepDisplay key={i} step={step} index={i} />
            ))}
          </div>
        ) : (
          <div className="chain-empty">
            <p>Select a source primitive to see the build chain.</p>
          </div>
        )}

        {chainResult && chainResult.finalOutput && (
          <div className="chain-output">
            <span className="chain-output__label">
              {PRIMITIVES[sourcePrimitive]?.shortName} output:
            </span>
            <code className="chain-output__value">
              {chainResult.finalOutput.length > 40
                ? chainResult.finalOutput.slice(0, 40) + '...'
                : chainResult.finalOutput}
            </code>
          </div>
        )}
      </div>
    </section>
  );
}
