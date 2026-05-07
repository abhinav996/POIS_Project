/**
 * DirectionToggle — Forward (A → B) / Backward (B → A) toggle
 */
export default function DirectionToggle({ direction, onDirectionChange }) {
  return (
    <div className="direction-toggle" id="direction-toggle">
      <span className="direction-toggle__label">Mode:</span>
      <div className="toggle-group toggle-group--small">
        <button
          className={`toggle-btn toggle-btn--sm ${direction === 'forward' ? 'toggle-btn--active' : ''}`}
          onClick={() => onDirectionChange('forward')}
          id="dir-forward"
        >
          Forward (A → B)
        </button>
        <span className="toggle-divider">/</span>
        <button
          className={`toggle-btn toggle-btn--sm ${direction === 'backward' ? 'toggle-btn--active' : ''}`}
          onClick={() => onDirectionChange('backward')}
          id="dir-backward"
        >
          Backward (B → A)
        </button>
      </div>
    </div>
  );
}
