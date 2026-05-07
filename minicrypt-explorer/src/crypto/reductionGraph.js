/**
 * Minicrypt Clique — Reduction Graph & Routing Table
 *
 * Implements a directed graph of all known reductions between primitives.
 * BFS finds shortest path for multi-step reductions.
 */

/* ─── Edge Definitions ─────────────────────────────────────── */

/**
 * Each edge: { from, to, theorem, securityClaim, paNumber, direction }
 */
const FORWARD_EDGES = [
  {
    from: 'OWF', to: 'PRG',
    theorem: 'HILL (Håstad-Impagliazzo-Levin-Luby)',
    securityClaim: 'If f is a OWF with hard-core predicate b, then G is a secure PRG. Inverting G ⇒ inverting f.',
    paNumber: 1,
    construction: 'Iterative hard-core-bit: G(x₀) = b(x₀) ∥ b(f(x₀)) ∥ ⋯',
  },
  {
    from: 'OWF', to: 'OWP',
    theorem: 'DLP Identity',
    securityClaim: 'DLP f(x) = g^x mod p is already a bijection on Z_q, hence a OWP.',
    paNumber: 1,
    construction: 'f(x) = g^x mod p (bijective on prime-order subgroup)',
  },
  {
    from: 'OWP', to: 'PRG',
    theorem: 'Goldreich-Levin + BM',
    securityClaim: 'Any OWP with a hard-core predicate yields a PRG: G(x) = (f(x), b(x)).',
    paNumber: 1,
    construction: 'G(x) = (f(x), b(x)) — expands by one bit per application',
  },
  {
    from: 'PRG', to: 'PRF',
    theorem: 'GGM Tree Construction',
    securityClaim: 'If G is a secure PRG, then F_k(x) via GGM tree is a secure PRF. Any PPT adversary making q queries has advantage ≤ negl(n).',
    paNumber: 2,
    construction: 'F_k(b₁⋯bₙ) = G_{bₙ}(⋯G_{b₁}(k))',
  },
  {
    from: 'PRF', to: 'PRP',
    theorem: 'Luby-Rackoff Construction',
    securityClaim: '3-round Feistel with independent PRF keys yields a secure PRP. 4 rounds yield a strong PRP.',
    paNumber: 2,
    construction: '3-round Feistel network using PRF as round function',
  },
  {
    from: 'PRF', to: 'MAC',
    theorem: 'PRF → MAC Construction',
    securityClaim: 'If F_k is a PRF, then Mac_k(m) = F_k(m) is EUF-CMA secure. Forgery ⇒ PRF distinguisher.',
    paNumber: 5,
    construction: 'Mac_k(m) = F_k(m)',
  },
  {
    from: 'PRP', to: 'PRF',
    theorem: 'PRP/PRF Switching Lemma',
    securityClaim: 'A PRP on {0,1}^n is indistinguishable from a PRF with advantage ≤ q²/2^(n+1) for q queries.',
    paNumber: 2,
    construction: 'Use PRP directly as PRF (e.g., AES in CTR/GCM mode)',
  },
  {
    from: 'PRP', to: 'MAC',
    theorem: 'Switching Lemma + PRF → MAC',
    securityClaim: 'PRP → PRF (switching lemma), then PRF → MAC. Concretely: AES-CMAC and CBC-MAC.',
    paNumber: 5,
    construction: 'PRP as PRF (switching), then Mac_k(m) = F_k(m)',
  },
  {
    from: 'CRHF', to: 'HMAC',
    theorem: 'HMAC Construction',
    securityClaim: 'If H has a PRF-secure compression function, then HMAC_k(m) is a secure MAC.',
    paNumber: 10,
    construction: 'HMAC_k(m) = H((k ⊕ opad) ∥ H((k ⊕ ipad) ∥ m))',
  },
  {
    from: 'HMAC', to: 'MAC',
    theorem: 'HMAC is a MAC',
    securityClaim: 'HMAC is EUF-CMA secure when the compression function is a PRF.',
    paNumber: 10,
    construction: 'Direct — HMAC satisfies the MAC interface',
  },
];

const BACKWARD_EDGES = [
  {
    from: 'PRG', to: 'OWF',
    theorem: 'PRG implies OWF',
    securityClaim: 'Any PRG G is immediately a OWF: define f(s) = G(s). Inversion ⇒ seed recovery ⇒ breaks pseudorandomness.',
    paNumber: 1,
    construction: 'f(s) = G(s) — inversion recovers seed, breaking PRG',
  },
  {
    from: 'OWP', to: 'OWF',
    theorem: 'OWP ⊆ OWF',
    securityClaim: 'A OWP is a special case of a OWF (bijective and hard to invert).',
    paNumber: 1,
    construction: 'Identity — every OWP is an OWF',
  },
  {
    from: 'PRF', to: 'PRG',
    theorem: 'PRF → PRG Construction',
    securityClaim: 'G(s) = F_s(0) ∥ F_s(1) is a length-doubling PRG. Distinguishing G ⇒ breaking the PRF.',
    paNumber: 2,
    construction: 'G(s) = F_s(0) ∥ F_s(1)',
  },
  {
    from: 'PRP', to: 'PRF',
    theorem: 'PRP/PRF Switching Lemma',
    securityClaim: 'PRP on super-polynomially large domain is computationally indistinguishable from PRF.',
    paNumber: 2,
    construction: 'Direct use of PRP as PRF',
  },
  {
    from: 'MAC', to: 'PRF',
    theorem: 'MAC ⇒ PRF (on random inputs)',
    securityClaim: 'A secure EUF-CMA MAC on uniformly random messages is a PRF. Unforgeability ⇒ pseudorandomness.',
    paNumber: 5,
    construction: 'Use MAC oracle as PRF oracle on uniform inputs',
  },
  {
    from: 'MAC', to: 'PRP',
    theorem: 'MAC → PRF → PRP (via Luby-Rackoff)',
    securityClaim: 'MAC ⇒ PRF (above), then PRF ⇒ PRP via Luby-Rackoff.',
    paNumber: 5,
    construction: 'MAC → PRF, then 3-round Feistel',
  },
  {
    from: 'PRG', to: 'OWP',
    theorem: 'Length-preserving PRG is OWP',
    securityClaim: 'A length-preserving PRG must be injective and hard to invert, hence a permutation on its range.',
    paNumber: 1,
    construction: 'PRG output space → permutation domain',
  },
  {
    from: 'HMAC', to: 'CRHF',
    theorem: 'HMAC → CRHF',
    securityClaim: 'Fix key k: H\'(m) = HMAC_k(m) is collision-resistant (collision ⇒ MAC forgery).',
    paNumber: 10,
    construction: 'Fix key, use HMAC as Merkle-Damgård compression function',
  },
  {
    from: 'MAC', to: 'HMAC',
    theorem: 'MAC in HMAC structure',
    securityClaim: 'Any PRF-based MAC can be cast in HMAC double-hash structure.',
    paNumber: 10,
    construction: 'Treat MAC as inner compression step of HMAC',
  },
  {
    from: 'PRF', to: 'OWF',
    theorem: 'PRF implies OWF',
    securityClaim: 'Define f(k) = F_k(0^n). Inverting f recovers k, breaking PRF security.',
    paNumber: 2,
    construction: 'f(k) = F_k(0^n)',
  },
];


/* ─── Graph Building ───────────────────────────────────────── */

function buildAdjacencyList(edges) {
  const adj = {};
  for (const edge of edges) {
    if (!adj[edge.from]) adj[edge.from] = [];
    adj[edge.from].push(edge);
  }
  return adj;
}

const forwardAdj = buildAdjacencyList(FORWARD_EDGES);
const backwardAdj = buildAdjacencyList(BACKWARD_EDGES);
const allAdj = buildAdjacencyList([...FORWARD_EDGES, ...BACKWARD_EDGES]);


/* ─── BFS Shortest Path ───────────────────────────────────── */

/**
 * Find shortest path from source to target in the reduction graph.
 * @param {string} source — primitive id
 * @param {string} target — primitive id
 * @param {'forward'|'backward'|'any'} mode
 * @returns {Array|null} — ordered list of edges, or null if no path
 */
export function findPath(source, target, mode = 'any') {
  if (source === target) return [];

  const adj = mode === 'forward' ? forwardAdj
            : mode === 'backward' ? backwardAdj
            : allAdj;

  // BFS
  const visited = new Set([source]);
  const queue = [[source, []]]; // [node, pathEdges]

  while (queue.length > 0) {
    const [current, path] = queue.shift();
    const neighbors = adj[current] || [];

    for (const edge of neighbors) {
      if (visited.has(edge.to)) continue;

      const newPath = [...path, edge];
      if (edge.to === target) return newPath;

      visited.add(edge.to);
      queue.push([edge.to, newPath]);
    }
  }

  return null; // no path found
}


/**
 * Produce the full reduction result for a (source, target) pair.
 * @param {string} source — source primitive id (A)
 * @param {string} target — target primitive id (B)
 * @param {string} direction — 'forward' or 'backward'
 * @returns {{ path: Array|null, supported: boolean, message: string }}
 */
export function getReduction(source, target, direction = 'forward') {
  if (source === target) {
    return {
      path: [],
      supported: true,
      message: `${source} and ${target} are the same primitive — no reduction needed.`,
    };
  }

  const mode = direction === 'forward' ? 'any' : 'any';
  const path = findPath(source, target, mode);

  if (path === null) {
    return {
      path: null,
      supported: false,
      message: `No known reduction path from ${source} to ${target}. This pair may not have a direct or multi-step reduction in the Minicrypt clique. Try switching the direction or choosing a different pair.`,
    };
  }

  const chainStr = [source, ...path.map(e => e.to)].join(' → ');
  return {
    path,
    supported: true,
    message: `Reduction chain: ${chainStr}`,
  };
}


/**
 * Build the proof summary for the full Foundation → A → B chain.
 * @param {string} foundationType — 'AES' or 'DLP'
 * @param {string} source — source primitive id (A)
 * @param {string} target — target primitive id (B)
 * @param {string} direction — 'forward' or 'backward'
 * @returns {{ leg1: string, leg2: string, theorems: Array, securityChain: string, fullChain: string }}
 */
export function buildProofSummary(foundationType, source, target, direction) {
  const reduction = getReduction(source, target, direction);

  // Leg 1: Foundation → source
  const foundationName = foundationType === 'AES' ? 'AES (PRP)' : 'DLP (g^x mod p)';
  const leg1 = `${foundationName} → ${source}`;

  if (!reduction.supported) {
    return {
      leg1,
      leg2: `${source} → ${target}: No known path`,
      theorems: [],
      securityChain: 'N/A — unsupported reduction pair.',
      fullChain: `${foundationName} → ${source} → ✗ ${target}`,
      supported: false,
      message: reduction.message,
    };
  }

  const chainNodes = [source, ...reduction.path.map(e => e.to)];
  const leg2 = chainNodes.join(' → ');
  const theorems = reduction.path.map(e => ({
    step: `${e.from} → ${e.to}`,
    theorem: e.theorem,
    securityClaim: e.securityClaim,
    paNumber: e.paNumber,
    construction: e.construction,
  }));

  const securityParts = reduction.path.map(
    e => `${e.theorem}: ${e.securityClaim.split('.')[0]}.`
  );
  const securityChain = securityParts.join('\n');

  return {
    leg1,
    leg2,
    theorems,
    securityChain,
    fullChain: `${foundationName} → ${leg2}`,
    supported: true,
    message: reduction.message,
  };
}


/* ─── Exports for routing table display ────────────────────── */

export { FORWARD_EDGES, BACKWARD_EDGES };
