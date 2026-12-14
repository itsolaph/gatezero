"""Tests for XAG circuit IR, exact FHE metrics, canonical WL hashing, and CaDiCaL CEC."""

import pytest

from gatezero.cec import check_equivalence
from gatezero.circuit import (
    XAGBuilder,
    XAGCircuit,
    XAGGate,
    evaluate_metrics,
    prune_dead_gates,
    simulate_single,
    structural_hash,
)
from gatezero.solvers import obfuscate_as_sybil_clone


def test_topological_validation_rejects_cycles_and_out_of_range():
    # Gate 0 has wire 3 (for num_inputs=2), max allowed literal is 5 (wire 2 negated).
    # Literal 6 references wire 3 itself -> cyclic -> must raise ValueError!
    with pytest.raises(ValueError):
        XAGCircuit(num_inputs=2, gates=[XAGGate(op="AND", a=2, b=6)], outputs=[6])

    # Out of range output literal
    with pytest.raises(ValueError):
        XAGCircuit(num_inputs=2, gates=[], outputs=[99])


def test_exact_fhe_and_depth_ignores_xor_and_not():
    b = XAGBuilder(num_inputs=4, strash=True)
    x0, x1, x2, x3 = b.inp(0), b.inp(1), b.inp(2), b.inp(3)
    # Pure XOR tree of depth 2 has AND_depth == 0!
    lin = b.xor2(b.xor2(x0, x1), b.inv(b.xor2(x2, x3)))
    c_lin = b.build([lin])
    m_lin = evaluate_metrics(c_lin)
    assert m_lin.and_depth == 0
    assert m_lin.and_count == 0
    assert m_lin.xor_count == 3

    # Balanced AND tree of 4 inputs: AND_depth == 2, AND_count == 3
    b2 = XAGBuilder(num_inputs=4, strash=True)
    p = b2.and_many([b2.inp(0), b2.inp(1), b2.inp(2), b2.inp(3)])
    m_bal = evaluate_metrics(b2.build([p]))
    assert m_bal.and_depth == 2
    assert m_bal.and_count == 3

    # Unbalanced AND chain of 4 inputs: AND_depth == 3, AND_count == 3
    b3 = XAGBuilder(num_inputs=4, strash=False)
    chain = b3.and2(b3.and2(b3.and2(b3.inp(0), b3.inp(1)), b3.inp(2)), b3.inp(3))
    m_chain = evaluate_metrics(b3.build([chain]))
    assert m_chain.and_depth == 3
    assert m_chain.and_count == 3


def test_cadical_cec_proves_equivalence_and_finds_counterexamples():
    # (a & b) ^ (a & c) == a & (b ^ c)
    b1 = XAGBuilder(num_inputs=3, strash=False)
    ref = b1.build([b1.xor2(b1.and2(b1.inp(0), b1.inp(1)), b1.and2(b1.inp(0), b1.inp(2)))])

    b2 = XAGBuilder(num_inputs=3, strash=True)
    opt = b2.build([b2.and2(b2.inp(0), b2.xor2(b2.inp(1), b2.inp(2)))])

    res = check_equivalence(ref, opt)
    assert res.status == "EQUIVALENT"
    assert res.is_equivalent
    assert res.counterexample is None

    # Now break one gate: a & (b & c) != a & (b ^ c)
    b3 = XAGBuilder(num_inputs=3, strash=True)
    bad = b3.build([b3.and2(b3.inp(0), b3.and2(b3.inp(1), b3.inp(2)))])
    res_bad = check_equivalence(ref, bad)
    assert res_bad.status == "NON_EQUIVALENT"
    assert not res_bad.is_equivalent
    assert res_bad.counterexample is not None
    assert simulate_single(ref, res_bad.counterexample) != simulate_single(bad, res_bad.counterexample)


def test_structural_hash_invariant_under_sybil_obfuscation():
    b = XAGBuilder(num_inputs=5, strash=True)
    t1 = b.and2(b.inp(0), b.xor2(b.inp(1), b.inp(2)))
    t2 = b.and2(b.inp(3), b.inv(b.inp(4)))
    orig = b.build([b.xor2(t1, t2), b.and2(t1, b.inv(t2))])

    h_orig = structural_hash(orig)
    for seed in (1, 7, 42, 999):
        clone = obfuscate_as_sybil_clone(orig, seed=seed)
        assert check_equivalence(orig, clone).is_equivalent
        assert structural_hash(clone) == h_orig, f"Sybil obfuscation seed={seed} evaded structural_hash!"


def test_dead_gate_pruning_preserves_semantics():
    b = XAGBuilder(num_inputs=3, strash=False)
    _dead = b.and2(b.inp(1), b.inp(2))
    live_out = b.xor2(b.inp(0), b.inp(2))
    raw = b.build([live_out], prune=False)
    pruned = prune_dead_gates(raw)
    assert len(raw.gates) == 2
    assert len(pruned.gates) == 1
    assert check_equivalence(raw, pruned).is_equivalent
