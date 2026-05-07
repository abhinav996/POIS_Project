import { useState, useMemo } from 'react';
import FoundationToggle from './components/FoundationToggle.jsx';
import BuildPanel from './components/BuildPanel.jsx';
import ReducePanel from './components/ReducePanel.jsx';
import ProofPanel from './components/ProofPanel.jsx';
import DirectionToggle from './components/DirectionToggle.jsx';
import PRGViewer from './components/PRGViewer.jsx';
import GGMTreeView from './components/GGMTreeView.jsx';
import CPAGamePanel from './components/CPAGamePanel.jsx';
import ModeAnimator from './components/ModeAnimator.jsx';
import MACPanel from './components/MACPanel.jsx';
import CCAPanel from './components/CCAPanel.jsx';
import MDChainViewer from './components/MDChainViewer.jsx';
import DLPHashPanel from './components/DLPHashPanel.jsx';
import BirthdayPanel from './components/BirthdayPanel.jsx';
import HMACPanel from './components/HMACPanel.jsx';
import DHPanel from './components/DHPanel.jsx';
import RSAPanel from './components/RSAPanel.jsx';
import PrimalityPanel from './components/PrimalityPanel.jsx';
import CRTPanel from './components/CRTPanel.jsx';
import SignaturePanel from './components/SignaturePanel.jsx';
import ElGamalPanel from './components/ElGamalPanel.jsx';
import CcaPkcPanel from './components/CcaPkcPanel.jsx';
import OTPanel from './components/OTPanel.jsx';
import SecureGatesPanel from './components/SecureGatesPanel.jsx';
import MPCPanel from './components/MPCPanel.jsx';
import { createFoundation } from './crypto/foundations.js';

/**
 * App — Main layout:
 *   Tier 1: FoundationToggle
 *   Tier 2: BuildPanel + ReducePanel (two-column)
 *   Tier 3: ProofPanel
 *   PA Demos: PRGViewer (PA#1) + GGMTreeView (PA#2)
 */
export default function App() {
  const [foundationType, setFoundationType] = useState('AES');
  const [sourcePrimitive, setSourcePrimitive] = useState('PRG');
  const [targetPrimitive, setTargetPrimitive] = useState('PRF');
  const [inputKey, setInputKey] = useState('a3f2e1d0c9b8a7f6');
  const [inputMessage, setInputMessage] = useState('1011');
  const [direction, setDirection] = useState('forward');
  const [activeTab, setActiveTab] = useState('explorer');

  const foundation = useMemo(() => createFoundation(foundationType), [foundationType]);
  const buildResult = useMemo(
    () => foundation.buildChain(sourcePrimitive, inputKey),
    [foundation, sourcePrimitive, inputKey]
  );

  const handleSourceChange = (pid) => {
    setSourcePrimitive(pid);
    if (pid === targetPrimitive) {
      const alts = ['OWF','PRG','OWP','PRF','PRP','MAC','CRHF','HMAC'].filter(p => p !== pid);
      setTargetPrimitive(alts[0]);
    }
  };

  return (
    <div className="app" id="app-root">
      {/* Tier 1 */}
      <FoundationToggle foundation={foundationType} onFoundationChange={setFoundationType} />

      {/* Tab Navigation */}
      <nav className="tab-nav" id="tab-nav">
        <button
          className={`tab-btn ${activeTab === 'explorer' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('explorer')}
        >
          🗺️ Clique Explorer
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa1' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa1')}
        >
          🔑 PA#1 — OWF & PRG
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa2' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa2')}
        >
          🌳 PA#2 — GGM PRF
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa3' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa3')}
        >
          🔐 PA#3 — CPA Enc
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa4' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa4')}
        >
          🧩 PA#4 — Modes
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa5' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa5')}
        >
          🏷️ PA#5 — MACs
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa6' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa6')}
        >
          🛡️ PA#6 — CCA
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa7' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa7')}
        >
          ⛓️ PA#7 — MD
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa8' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa8')}
        >
          #️⃣ PA#8 — CRHF
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa9' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa9')}
        >
          🎂 PA#9 — Birthday
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa10' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa10')}
        >
          🔐 PA#10 — HMAC
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa11' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa11')}
        >
          🔑 PA#11 — DH
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa12' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa12')}
        >
          🔏 PA#12 — RSA
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa13' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa13')}
        >
          🔬 PA#13 — Primes
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa14' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa14')}
        >
          🧮 PA#14 — CRT
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa15' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa15')}
        >
          ✍️ PA#15 — Sigs
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa16' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa16')}
        >
          🔐 PA#16 — ElGamal
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa17' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa17')}
        >
          🛡️ PA#17 — CCA
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa18' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa18')}
        >
          🔀 PA#18 — OT
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa19' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa19')}
        >
          🔗 PA#19 — AND
        </button>
        <button
          className={`tab-btn ${activeTab === 'pa20' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('pa20')}
        >
          🌐 PA#20 — MPC
        </button>
      </nav>

      {/* Explorer Tab */}
      {activeTab === 'explorer' && (
        <>
          <DirectionToggle direction={direction} onDirectionChange={setDirection} />
          <main className="columns" id="main-columns">
            <BuildPanel
              foundation={foundation}
              sourcePrimitive={sourcePrimitive}
              onSourceChange={handleSourceChange}
              inputKey={inputKey}
              onInputKeyChange={setInputKey}
            />
            <ReducePanel
              sourcePrimitive={sourcePrimitive}
              targetPrimitive={targetPrimitive}
              onTargetChange={setTargetPrimitive}
              inputMessage={inputMessage}
              onInputMessageChange={setInputMessage}
              direction={direction}
              buildResult={buildResult}
            />
          </main>
          <ProofPanel
            foundationType={foundationType}
            sourcePrimitive={sourcePrimitive}
            targetPrimitive={targetPrimitive}
            direction={direction}
          />
        </>
      )}

      {/* PA#1 Demo Tab */}
      {activeTab === 'pa1' && <PRGViewer />}

      {/* PA#2 Demo Tab */}
      {activeTab === 'pa2' && <GGMTreeView />}

      {/* PA#3 Demo Tab */}
      {activeTab === 'pa3' && <CPAGamePanel />}

      {/* PA#4 Demo Tab */}
      {activeTab === 'pa4' && <ModeAnimator />}

      {/* PA#5 Demo Tab */}
      {activeTab === 'pa5' && <MACPanel />}

      {/* PA#6 Demo Tab */}
      {activeTab === 'pa6' && <CCAPanel />}

      {/* PA#7 Demo Tab */}
      {activeTab === 'pa7' && <MDChainViewer />}

      {/* PA#8 Demo Tab */}
      {activeTab === 'pa8' && <DLPHashPanel />}

      {/* PA#9 Demo Tab */}
      {activeTab === 'pa9' && <BirthdayPanel />}

      {/* PA#10 Demo Tab */}
      {activeTab === 'pa10' && <HMACPanel />}

      {/* PA#11 Demo Tab */}
      {activeTab === 'pa11' && <DHPanel />}

      {/* PA#12 Demo Tab */}
      {activeTab === 'pa12' && <RSAPanel />}

      {/* PA#13 Demo Tab */}
      {activeTab === 'pa13' && <PrimalityPanel />}

      {/* PA#14 Demo Tab */}
      {activeTab === 'pa14' && <CRTPanel />}

      {/* PA#15 Demo Tab */}
      {activeTab === 'pa15' && <SignaturePanel />}

      {/* PA#16 Demo Tab */}
      {activeTab === 'pa16' && <ElGamalPanel />}

      {/* PA#17 Demo Tab */}
      {activeTab === 'pa17' && <CcaPkcPanel />}

      {/* PA#18 Demo Tab */}
      {activeTab === 'pa18' && <OTPanel />}

      {/* PA#19 Demo Tab */}
      {activeTab === 'pa19' && <SecureGatesPanel />}

      {/* PA#20 Demo Tab */}
      {activeTab === 'pa20' && <MPCPanel />}
    </div>
  );
}
