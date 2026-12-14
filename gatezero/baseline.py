"""Deterministic validator baseline XAG optimizer (structural hashing + constant/identity folding).

Every epoch challenge is pre-processed through this exact baseline so miners ONLY receive
rewards for strictly beating an honest deterministic structural simplification baseline.
"""

from __future__ import annotations

from gatezero.circuit import (
    CircuitMetrics,
    XAGBuilder,
    XAGCircuit,
    evaluate_metrics,
    lit_is_neg,
    lit_wire,
)


def baseline_optimize(circuit: XAGCircuit) -> XAGCircuit:
    """Single-pass deterministic strash + constant/identity/self-cancellation folding."""
    n_in = circuit.num_inputs
    b = XAGBuilder(num_inputs=n_in, strash=True)

    wire_map: list[int] = [0] + [b.inp(i) for i in range(n_in)]

    def mapped(lit: int) -> int:
        v = wire_map[lit_wire(lit)]
        return (v ^ 1) if lit_is_neg(lit) else v

    for gate in circuit.gates:
        ma = mapped(gate.a)
        mb = mapped(gate.b)
        if gate.op == "AND":
            wire_map.append(b.and2(ma, mb))
        else:
            wire_map.append(b.xor2(ma, mb))

    new_outs = [mapped(olit) for olit in circuit.outputs]
    return b.build(new_outs, prune=True)


def evaluate_baseline(circuit: XAGCircuit) -> tuple[XAGCircuit, CircuitMetrics]:
    opt = baseline_optimize(circuit)
    return opt, evaluate_metrics(opt)
