"""Deterministic SAT-based Combinational Equivalence Checker (CEC) via PySAT CaDiCaL 195.

Key Bittensor Consensus Property:
  Verification uses a deterministic conflict budget (`solver.conf_budget(...)` + `solve_limited()`)
  instead of a wall-clock timeout. Every validator regardless of CPU clock speed reaches the
  bit-identical verdict (EQUIVALENT / NON_EQUIVALENT / BUDGET_EXCEEDED), maximizing Yuma `vtrust`.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass
from typing import Literal

from pysat.solvers import Cadical195

from gatezero.circuit import XAGCircuit, lit_is_neg, lit_wire, simulate_single, simulate_word64

CECStatus = Literal["EQUIVALENT", "NON_EQUIVALENT", "BUDGET_EXCEEDED", "ARITY_MISMATCH"]

DEFAULT_CONFLICT_BUDGET = 100_000


@dataclass(frozen=True)
class CECResult:
    status: CECStatus
    counterexample: list[int] | None
    ref_output: list[int] | None
    cand_output: list[int] | None
    conflicts_budget: int
    clauses: int
    variables: int
    elapsed_ms: float

    @property
    def is_equivalent(self) -> bool:
        return self.status == "EQUIVALENT"


def _fast_sim_prefilter(ref: XAGCircuit, cand: XAGCircuit, rounds: int = 4) -> list[int] | None:
    """Deterministic bit-parallel 64*rounds random-vector prefilter (catches broken circuits in <0.1ms)."""
    n_in = ref.num_inputs
    rng = random.Random(0x6A7E2E70 ^ (n_in << 16) ^ len(ref.outputs))
    mask = (1 << 64) - 1

    for r in range(rounds):
        if r == 0 and n_in <= 6:
            # Exhaustive check for <= 6 inputs inside one 64-bit word!
            n_vec = 1 << n_in
            sub_mask = (1 << n_vec) - 1
            words = []
            for i in range(n_in):
                w = 0
                for v in range(n_vec):
                    if (v >> i) & 1:
                        w |= 1 << v
                words.append(w)
            o_ref = simulate_word64(ref, words, mask=sub_mask)
            o_cand = simulate_word64(cand, words, mask=sub_mask)
        else:
            words = [rng.getrandbits(64) for _ in range(n_in)]
            o_ref = simulate_word64(ref, words, mask=mask)
            o_cand = simulate_word64(cand, words, mask=mask)

        diff = 0
        for a, b in zip(o_ref, o_cand):
            diff |= a ^ b
        if diff:
            # Extract lowest differing bit position deterministically
            bit_idx = (diff & -diff).bit_length() - 1
            return [(w >> bit_idx) & 1 for w in words]

        if r == 0 and n_in <= 6:
            # Exhaustive check already covered all 2^n inputs!
            return None

    return None


def _encode_circuit_tseitin(
    circuit: XAGCircuit,
    input_vars: list[int],
    const_false_var: int,
    next_var: int,
    clauses: list[list[int]],
) -> tuple[list[int], int]:
    """Encode an XAGCircuit into CNF clauses via exact Tseitin transformation.

    Returns (output_cnf_lits, updated_next_var).
    """
    n_in = circuit.num_inputs
    wire_to_var: list[int] = [const_false_var] + list(input_vars)

    def to_cnf_lit(xag_lit: int) -> int:
        v = wire_to_var[lit_wire(xag_lit)]
        return -v if lit_is_neg(xag_lit) else v

    for gate in circuit.gates:
        a = to_cnf_lit(gate.a)
        b = to_cnf_lit(gate.b)
        c = next_var
        next_var += 1
        wire_to_var.append(c)

        if gate.op == "AND":
            # c <-> (a & b)
            clauses.append([-c, a])
            clauses.append([-c, b])
            clauses.append([c, -a, -b])
        else:
            # c <-> (a ^ b)
            clauses.append([-c, a, b])
            clauses.append([-c, -a, -b])
            clauses.append([c, -a, b])
            clauses.append([c, a, -b])

    out_lits = [to_cnf_lit(olit) for olit in circuit.outputs]
    return out_lits, next_var


def check_equivalence(
    ref: XAGCircuit,
    cand: XAGCircuit,
    conflict_budget: int = DEFAULT_CONFLICT_BUDGET,
) -> CECResult:
    """Formally verify whether `cand` is functionally identical to `ref` on all 2^n inputs.

    Returns:
      - EQUIVALENT: proved UNSAT on miter (complete proof over all 2^n inputs).
      - NON_EQUIVALENT: exact verified counterexample input vector `x*`.
      - BUDGET_EXCEEDED: deterministic conflict limit reached (validator rejects deterministically).
    """
    t0 = time.perf_counter()
    if conflict_budget < 1:
        raise ValueError(f"conflict_budget must be >= 1, got {conflict_budget}")

    if ref.num_inputs != cand.num_inputs or len(ref.outputs) != len(cand.outputs):
        return CECResult(
            status="ARITY_MISMATCH",
            counterexample=None,
            ref_output=None,
            cand_output=None,
            conflicts_budget=conflict_budget,
            clauses=0,
            variables=0,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    # Fast deterministic prefilter (catches mismatches immediately; exhaustive for n <= 6)
    cex = _fast_sim_prefilter(ref, cand)
    if cex is not None:
        return CECResult(
            status="NON_EQUIVALENT",
            counterexample=cex,
            ref_output=simulate_single(ref, cex),
            cand_output=simulate_single(cand, cex),
            conflicts_budget=conflict_budget,
            clauses=0,
            variables=0,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    n_in = ref.num_inputs
    clauses: list[list[int]] = []

    # Variable 1 is pinned FALSE (CONST_0); variables 2..n_in+1 are shared primary inputs
    const_false_var = 1
    clauses.append([-const_false_var])
    input_vars = list(range(2, n_in + 2))
    next_var = n_in + 2

    ref_outs, next_var = _encode_circuit_tseitin(ref, input_vars, const_false_var, next_var, clauses)
    cand_outs, next_var = _encode_circuit_tseitin(cand, input_vars, const_false_var, next_var, clauses)

    # Miter: assert OR_k (ref_outs[k] XOR cand_outs[k])
    diff_vars: list[int] = []
    for ro, co in zip(ref_outs, cand_outs):
        d = next_var
        next_var += 1
        diff_vars.append(d)
        clauses.append([-d, ro, co])
        clauses.append([-d, -ro, -co])
        clauses.append([d, -ro, co])
        clauses.append([d, ro, -co])
    clauses.append(diff_vars)

    with Cadical195(bootstrap_with=clauses) as solver:
        solver.conf_budget(conflict_budget)
        sat = solver.solve_limited(expect_interrupt=True)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if sat is False:
            return CECResult(
                status="EQUIVALENT",
                counterexample=None,
                ref_output=None,
                cand_output=None,
                conflicts_budget=conflict_budget,
                clauses=len(clauses),
                variables=next_var - 1,
                elapsed_ms=elapsed_ms,
            )

        if sat is True:
            model = set(solver.get_model() or [])
            cex_bits = [1 if v in model else 0 for v in input_vars]
            r_out = simulate_single(ref, cex_bits)
            c_out = simulate_single(cand, cex_bits)
            # Sanity invariant: counterexample must genuinely disagree
            if r_out == c_out:
                raise RuntimeError("Internal CEC bug: SAT model did not disagree on simulation")
            return CECResult(
                status="NON_EQUIVALENT",
                counterexample=cex_bits,
                ref_output=r_out,
                cand_output=c_out,
                conflicts_budget=conflict_budget,
                clauses=len(clauses),
                variables=next_var - 1,
                elapsed_ms=elapsed_ms,
            )

        return CECResult(
            status="BUDGET_EXCEEDED",
            counterexample=None,
            ref_output=None,
            cand_output=None,
            conflicts_budget=conflict_budget,
            clauses=len(clauses),
            variables=next_var - 1,
            elapsed_ms=elapsed_ms,
        )
