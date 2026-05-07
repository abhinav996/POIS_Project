/**
 * PA#20 — All 2-Party Secure Computation (Yao / GMW)
 *
 * Circuit evaluator using PA#19 gates (AND, XOR, NOT).
 * Each AND → PA#19 → PA#18 OT → PA#16 ElGamal → PA#11 DH → PA#13 MR
 *
 * Three mandatory circuits:
 *   A. Millionaire's Problem (comparison: x > y)
 *   B. Secure Equality Test (x == y)
 *   C. Secure Bit-Addition (x + y mod 2^n)
 *
 * No library substitutions at any layer.
 */

import { secureAND, secureXOR, secureNOT } from './secureGates.js';

/* ═══ Circuit Definition ══════════════════════════════════ */

/**
 * A gate in the circuit DAG.
 * @typedef {{ type: 'AND'|'XOR'|'NOT', inputs: number[], output: number }} Gate
 */

/**
 * Circuit — DAG of AND, XOR, NOT gates.
 *
 * Wires are identified by integer indices.
 * Input wires for Alice: aliceWires[]
 * Input wires for Bob:   bobWires[]
 * Output wires:          outputWires[]
 */
export class Circuit {
  constructor({ gates, aliceWires, bobWires, outputWires, name }) {
    this.gates = gates;           // Gate[] in topological order
    this.aliceWires = aliceWires;
    this.bobWires = bobWires;
    this.outputWires = outputWires;
    this.name = name || 'Custom Circuit';
  }

  /** Plain (insecure) evaluation for testing correctness. */
  evaluate(aliceBits, bobBits) {
    const wires = {};
    this.aliceWires.forEach((w, i) => { wires[w] = aliceBits[i]; });
    this.bobWires.forEach((w, i) => { wires[w] = bobBits[i]; });

    for (const gate of this.gates) {
      if (gate.type === 'NOT') {
        wires[gate.output] = wires[gate.inputs[0]] ^ 1;
      } else if (gate.type === 'XOR') {
        wires[gate.output] = wires[gate.inputs[0]] ^ wires[gate.inputs[1]];
      } else if (gate.type === 'AND') {
        wires[gate.output] = wires[gate.inputs[0]] & wires[gate.inputs[1]];
      }
    }
    return this.outputWires.map(w => wires[w]);
  }

  /** Count AND gates (= OT calls required). */
  countAND() {
    return this.gates.filter(g => g.type === 'AND').length;
  }
  countXOR() {
    return this.gates.filter(g => g.type === 'XOR').length;
  }
  countNOT() {
    return this.gates.filter(g => g.type === 'NOT').length;
  }
}

/* ═══ Task 2 — Secure Circuit Evaluation ══════════════════ */

/**
 * Secure_Eval: evaluate circuit using PA#19 secure gates.
 * Traverses in topological order, calling secureAND/XOR/NOT.
 *
 * @param {Circuit} circuit
 * @param {number[]} aliceBits — Alice's private input bits
 * @param {number[]} bobBits   — Bob's private input bits
 * @param {function} [onGate]  — callback(gateIdx, totalGates) for progress
 * @returns {{ outputBits, gateLog, otCalls, timeMs }}
 */
export function secureEval(circuit, aliceBits, bobBits, onGate) {
  const wires = {};
  circuit.aliceWires.forEach((w, i) => { wires[w] = aliceBits[i]; });
  circuit.bobWires.forEach((w, i) => { wires[w] = bobBits[i]; });

  const gateLog = [];
  let otCalls = 0;
  const startTime = performance.now();

  for (let i = 0; i < circuit.gates.length; i++) {
    const gate = circuit.gates[i];
    let result;

    if (gate.type === 'NOT') {
      const r = secureNOT(wires[gate.inputs[0]]);
      result = r.result;
      gateLog.push({
        idx: i, type: 'NOT',
        input: `w${gate.inputs[0]}=${wires[gate.inputs[0]]}`,
        output: `w${gate.output}=${result}`, ot: 0,
      });
    } else if (gate.type === 'XOR') {
      const r = secureXOR(wires[gate.inputs[0]], wires[gate.inputs[1]]);
      result = r.result;
      gateLog.push({
        idx: i, type: 'XOR',
        input: `w${gate.inputs[0]}⊕w${gate.inputs[1]}`,
        output: `w${gate.output}=${result}`, ot: 0,
      });
    } else if (gate.type === 'AND') {
      const r = secureAND(wires[gate.inputs[0]], wires[gate.inputs[1]]);
      result = r.result;
      otCalls++;
      gateLog.push({
        idx: i, type: 'AND',
        input: `w${gate.inputs[0]}∧w${gate.inputs[1]}`,
        output: `w${gate.output}=${result}`, ot: 1,
      });
    }

    wires[gate.output] = result;
    if (onGate) onGate(i + 1, circuit.gates.length);
  }

  const timeMs = performance.now() - startTime;
  const outputBits = circuit.outputWires.map(w => wires[w]);

  return { outputBits, gateLog, otCalls, timeMs };
}

/* ═══ Task 3A — Millionaire's Problem (Comparison) ═══════ */

/**
 * Build a comparison circuit: x > y for n-bit integers.
 *
 * Ripple comparator from MSB to LSB:
 *   gt_i = gt_{i+1} OR (eq_{i+1} AND x_i AND NOT(y_i))
 *   eq_i = eq_{i+1} AND NOT(XOR(x_i, y_i))
 *
 * For simplicity, start from MSB. gt_{n} = 0, eq_{n} = 1.
 *
 * Using only AND, XOR, NOT:
 *   OR(a,b) = XOR(XOR(a,b), AND(a,b))  [a OR b = a XOR b XOR (a AND b)]
 */
export function buildComparisonCircuit(n) {
  const gates = [];
  let wireIdx = 2 * n; // first free wire after inputs
  const aliceWires = []; // x_{n-1}...x_0 (MSB first)
  const bobWires = [];
  for (let i = 0; i < n; i++) aliceWires.push(i);         // wires 0..n-1
  for (let i = 0; i < n; i++) bobWires.push(n + i);       // wires n..2n-1

  // Constant wires: gt = 0, eq = 1 (we'll simulate with input bits)
  // Use wire values computed gate-by-gate
  // Initialize: gt_{MSB+1} = 0, eq_{MSB+1} = 1
  // We can set gt_init as XOR(x_0, x_0) = 0 and eq_init as NOT(gt_init) = 1
  const gtInitWire = wireIdx++;
  gates.push({ type: 'XOR', inputs: [0, 0], output: gtInitWire }); // = 0
  const eqInitWire = wireIdx++;
  gates.push({ type: 'NOT', inputs: [gtInitWire], output: eqInitWire }); // = 1

  let gtWire = gtInitWire;
  let eqWire = eqInitWire;

  // Process bits from MSB (index 0) to LSB (index n-1)
  for (let i = 0; i < n; i++) {
    const xi = aliceWires[i]; // x_i (MSB first)
    const yi = bobWires[i];

    // diff_i = XOR(x_i, y_i)
    const diffWire = wireIdx++;
    gates.push({ type: 'XOR', inputs: [xi, yi], output: diffWire });

    // not_yi = NOT(y_i)
    const notYi = wireIdx++;
    gates.push({ type: 'NOT', inputs: [yi], output: notYi });

    // xi_gt_yi = AND(x_i, not_yi) — x_i > y_i at this bit
    const xiGtYi = wireIdx++;
    gates.push({ type: 'AND', inputs: [xi, notYi], output: xiGtYi });

    // eq_and_gt_bit = AND(eq, xi_gt_yi) — this bit matters only if all higher bits are equal
    const eqAndGtBit = wireIdx++;
    gates.push({ type: 'AND', inputs: [eqWire, xiGtYi], output: eqAndGtBit });

    // new_gt = OR(gt, eqAndGtBit) = XOR(XOR(gt, eqAndGtBit), AND(gt, eqAndGtBit))
    const gtXorNew = wireIdx++;
    gates.push({ type: 'XOR', inputs: [gtWire, eqAndGtBit], output: gtXorNew });
    const gtAndNew = wireIdx++;
    gates.push({ type: 'AND', inputs: [gtWire, eqAndGtBit], output: gtAndNew });
    const newGtWire = wireIdx++;
    gates.push({ type: 'XOR', inputs: [gtXorNew, gtAndNew], output: newGtWire });

    // not_diff_i = NOT(diff_i) — bits are equal at this position
    const notDiff = wireIdx++;
    gates.push({ type: 'NOT', inputs: [diffWire], output: notDiff });

    // new_eq = AND(eq, not_diff) — still equal through this bit
    const newEqWire = wireIdx++;
    gates.push({ type: 'AND', inputs: [eqWire, notDiff], output: newEqWire });

    gtWire = newGtWire;
    eqWire = newEqWire;
  }

  return new Circuit({
    gates, aliceWires, bobWires,
    outputWires: [gtWire],
    name: `Millionaire's Problem (${n}-bit)`,
  });
}

/* ═══ Task 3B — Secure Equality Test ═════════════════════ */

/**
 * Build an equality circuit: x == y for n-bit integers.
 * XOR each bit pair, NOT each diff, AND all together.
 */
export function buildEqualityCircuit(n) {
  const gates = [];
  let wireIdx = 2 * n;
  const aliceWires = [];
  const bobWires = [];
  for (let i = 0; i < n; i++) aliceWires.push(i);
  for (let i = 0; i < n; i++) bobWires.push(n + i);

  // For each bit: diff_i = XOR(x_i, y_i), eq_i = NOT(diff_i)
  const eqBits = [];
  for (let i = 0; i < n; i++) {
    const diffWire = wireIdx++;
    gates.push({ type: 'XOR', inputs: [aliceWires[i], bobWires[i]], output: diffWire });
    const notDiffWire = wireIdx++;
    gates.push({ type: 'NOT', inputs: [diffWire], output: notDiffWire });
    eqBits.push(notDiffWire);
  }

  // AND all eq bits together: all_equal = AND(eq_0, AND(eq_1, AND(...)))
  let accum = eqBits[0];
  for (let i = 1; i < n; i++) {
    const andWire = wireIdx++;
    gates.push({ type: 'AND', inputs: [accum, eqBits[i]], output: andWire });
    accum = andWire;
  }

  return new Circuit({
    gates, aliceWires, bobWires,
    outputWires: [accum],
    name: `Equality Test (${n}-bit)`,
  });
}

/* ═══ Task 3C — Secure Bit-Addition ══════════════════════ */

/**
 * Build a ripple-carry adder: sum = x + y mod 2^n.
 *
 * Full adder per bit:
 *   sum_i     = x_i ⊕ y_i ⊕ carry_i
 *   carry_{i+1} = (x_i ∧ y_i) ∨ (carry_i ∧ (x_i ⊕ y_i))
 *
 * OR(a,b) = XOR(XOR(a,b), AND(a,b))
 */
export function buildAdditionCircuit(n) {
  const gates = [];
  let wireIdx = 2 * n;
  const aliceWires = []; // x_0 ... x_{n-1} (LSB first)
  const bobWires = [];
  for (let i = 0; i < n; i++) aliceWires.push(i);
  for (let i = 0; i < n; i++) bobWires.push(n + i);

  // carry_0 = 0 (XOR(x_0, x_0) = 0)
  const carry0 = wireIdx++;
  gates.push({ type: 'XOR', inputs: [0, 0], output: carry0 });

  let carryWire = carry0;
  const sumWires = [];

  for (let i = 0; i < n; i++) {
    const xi = aliceWires[i];
    const yi = bobWires[i];

    // p_i = x_i ⊕ y_i
    const pi = wireIdx++;
    gates.push({ type: 'XOR', inputs: [xi, yi], output: pi });

    // sum_i = p_i ⊕ carry_i
    const si = wireIdx++;
    gates.push({ type: 'XOR', inputs: [pi, carryWire], output: si });
    sumWires.push(si);

    if (i < n - 1) {
      // g_i = x_i ∧ y_i
      const gi = wireIdx++;
      gates.push({ type: 'AND', inputs: [xi, yi], output: gi });

      // prop_carry = carry_i ∧ p_i
      const propCarry = wireIdx++;
      gates.push({ type: 'AND', inputs: [carryWire, pi], output: propCarry });

      // carry_{i+1} = OR(g_i, propCarry) = XOR(XOR(g_i, propCarry), AND(g_i, propCarry))
      const orXor = wireIdx++;
      gates.push({ type: 'XOR', inputs: [gi, propCarry], output: orXor });
      const orAnd = wireIdx++;
      gates.push({ type: 'AND', inputs: [gi, propCarry], output: orAnd });
      const newCarry = wireIdx++;
      gates.push({ type: 'XOR', inputs: [orXor, orAnd], output: newCarry });

      carryWire = newCarry;
    }
  }

  return new Circuit({
    gates, aliceWires, bobWires,
    outputWires: sumWires,
    name: `Bit-Addition (${n}-bit)`,
  });
}

/* ═══ Helpers: Number ↔ Bits ════════════════════════════ */

/**
 * Convert integer to n-bit array (MSB first for comparison, LSB first for addition).
 */
export function intToBitsMSB(x, n) {
  const bits = [];
  for (let i = n - 1; i >= 0; i--) bits.push((x >> i) & 1);
  return bits;
}

export function intToBitsLSB(x, n) {
  const bits = [];
  for (let i = 0; i < n; i++) bits.push((x >> i) & 1);
  return bits;
}

export function bitsToInt(bits) {
  let v = 0;
  for (let i = 0; i < bits.length; i++) v |= (bits[i] << i);
  return v;
}

export function bitsMSBToInt(bits) {
  let v = 0;
  for (let i = 0; i < bits.length; i++) v = (v << 1) | bits[i];
  return v;
}

/* ═══ Task 5 — End-to-End Lineage ════════════════════════ */

export function getLineage() {
  return [
    'PA#20 Secure_Eval (evaluating AND gate)',
    '  └── calls PA#19 Secure_AND(a, b)',
    '        └── calls PA#18 OT_Sender_Step(pk_0, pk_1, m0=0, m1=a)',
    '              └── calls PA#16 ElGamal_Enc(pk, m)',
    '                    └── uses PA#11 DH group (p, g, q)',
    '                          └── built from PA#13 Miller-Rabin(p, k=40)',
    '',
    'PA#20 Secure_Eval (evaluating XOR gate)',
    '  └── calls PA#19 Secure_XOR(a, b)  [free — no OT]',
    '',
    'PA#20 Secure_Eval (evaluating NOT gate)',
    '  └── calls PA#19 Secure_NOT(a)     [free — local flip]',
  ];
}
