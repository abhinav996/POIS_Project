import { useState } from 'react';

/**
 * FoundationToggle — Tier 1 Top Bar
 * Toggle between AES-128 (PRP) and DLP (g^x mod p) foundations.
 */
export default function FoundationToggle({ foundation, onFoundationChange }) {
  return (
    <header className="foundation-bar" id="foundation-toggle-bar">
      <div className="foundation-bar__left">
        <span className="foundation-bar__label">Foundation:</span>
        <div className="toggle-group" id="foundation-toggle">
          <button
            className={`toggle-btn ${foundation === 'AES' ? 'toggle-btn--active' : ''}`}
            onClick={() => onFoundationChange('AES')}
            id="toggle-aes"
          >
            <span className="toggle-btn__icon">🔐</span>
            AES-128 (PRP)
          </button>
          <span className="toggle-divider">/</span>
          <button
            className={`toggle-btn ${foundation === 'DLP' ? 'toggle-btn--active' : ''}`}
            onClick={() => onFoundationChange('DLP')}
            id="toggle-dlp"
          >
            <span className="toggle-btn__icon">🔢</span>
            DLP (g<sup>x</sup> mod p)
          </button>
        </div>
      </div>
      <div className="foundation-bar__right">
        <h1 className="foundation-bar__title">CS8.401 Minicrypt Clique Explorer</h1>
      </div>
    </header>
  );
}
