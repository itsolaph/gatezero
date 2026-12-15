"""Security and anti-gaming tests for GateZero incentive mechanism."""

from gatezero.challenges import ALL_FAMILIES, generate_epoch_challenge
from gatezero.incentive import (
    MinerSubmission,
    compute_overlap_decay,
    compute_solution_commit,
    score_epoch,
)
from gatezero.solvers import (
    AlgebraicTreeMiner,
    DistributiveFactorMiner,
    HybridPortfolioMiner,
    NonEquivCheaterMiner,
    obfuscate_as_sybil_clone,
)


def test_incentive_zeroes_cheater_sybil_bad_commit_and_non_improvement():
    ch = generate_epoch_challenge(netuid=1, epoch=2, block_hash="0x00ff11", family="sbox_nonlinear")

    m1 = AlgebraicTreeMiner().solve(ch.reference_circuit)
    m2 = DistributiveFactorMiner().solve(ch.reference_circuit)
    m3 = HybridPortfolioMiner().solve(ch.reference_circuit)
    cheater = NonEquivCheaterMiner().solve(ch.reference_circuit)
    sybil = obfuscate_as_sybil_clone(m3, seed=77)
    lazy = ch.baseline_circuit

    def mk(uid, hk, name, order, nonce, circ, override_commit=None):
        c_hash = override_commit or compute_solution_commit(hk, ch.challenge_id, nonce, circ)
        return MinerSubmission(
            uid=uid,
            hotkey=hk,
            solver_name=name,
            commit_hash=c_hash,
            commit_order=order,
            nonce=nonce,
            circuit=circ,
        )

    subs = [
        mk(0, "hk_honest_1", "algebraic", 1, "n1", m1),
        mk(1, "hk_honest_2", "distributive", 2, "n2", m2),
        mk(2, "hk_honest_3", "hybrid", 3, "n3", m3),
        # Sybil commits AFTER uid=2 with obfuscated clone of m3 -> MUST score 0.0!
        mk(3, "hk_sybil", "sybil_clone", 4, "n4", sybil),
        # Non-equivalent depth-0 cheater -> MUST be caught by CaDiCaL CEC -> 0.0!
        mk(4, "hk_cheater", "cheater", 5, "n5", cheater),
        # Bad commit hash -> MUST be rejected -> 0.0!
        mk(5, "hk_bad_commit", "bad_commit", 6, "n6", m3, override_commit="00" * 32),
        # Lazy baseline copy -> MUST be rejected before SAT -> 0.0!
        mk(6, "hk_lazy", "baseline_copy", 7, "n7", lazy),
    ]

    rep = score_epoch(ch, subs)
    by_uid = {e.uid: e for e in rep.evaluations}

    assert by_uid[2].status == "OK"
    assert by_uid[2].normalized_weight > 0.0
    assert by_uid[3].status == "SYBIL_STRUCTURAL_CLONE"
    assert by_uid[3].cloned_from_uid == 2
    assert by_uid[3].normalized_weight == 0.0
    assert by_uid[4].status == "CEC_NON_EQUIVALENT"
    assert by_uid[4].cec is not None and by_uid[4].cec.counterexample is not None
    assert by_uid[4].normalized_weight == 0.0
    assert by_uid[5].status == "BAD_COMMIT_HASH"
    assert by_uid[5].normalized_weight == 0.0
    assert by_uid[6].status == "NO_BASELINE_IMPROVEMENT"
    assert by_uid[6].normalized_weight == 0.0

    # Total weights sum strictly to 1.0
    assert abs(sum(rep.weights_by_uid.values()) - 1.0) < 1e-9


def test_overlap_decay_computation_across_rotating_families():
    solvers = [AlgebraicTreeMiner(), DistributiveFactorMiner(), HybridPortfolioMiner()]
    hist = []
    for e in range(8):
        fam = ALL_FAMILIES[e % len(ALL_FAMILIES)]
        ch = generate_epoch_challenge(netuid=1, epoch=e, block_hash=f"0xblk{e}", family=fam)
        subs = []
        for uid, s in enumerate(solvers):
            circ = s.solve(ch.reference_circuit)
            hk = f"hk_{uid}"
            nonce = f"nonce_{e}_{uid}"
            subs.append(
                MinerSubmission(
                    uid=uid,
                    hotkey=hk,
                    solver_name=s.name,
                    commit_hash=compute_solution_commit(hk, ch.challenge_id, nonce, circ),
                    commit_order=uid + 1,
                    nonce=nonce,
                    circuit=circ,
                )
            )
        rep = score_epoch(ch, subs)
        hist.append(rep.weights_by_uid)

    decay = compute_overlap_decay(hist, max_lag=3)
    assert set(decay.keys()) == {1, 2, 3}
    for val in decay.values():
        assert 0.0 <= val <= 1.0


def test_structural_hash_defeats_xor_padding_reassociation_and_and_polarity_rewrites():
    from gatezero.circuit import XAGBuilder, structural_hash

    # Base: y = (x0 & x1) ^ x2 ^ x3
    b0 = XAGBuilder(num_inputs=4, strash=False)
    x0, x1, x2, x3 = [b0.inp(i) for i in range(4)]
    c_base = b0.build([b0.xor2(b0.xor2(b0.and2(x0, x1), x2), x3)], prune=False)

    # Evasion 1: append redundant (out ^ x0) ^ x0
    b1 = XAGBuilder(num_inputs=4, strash=False)
    x0, x1, x2, x3 = [b1.inp(i) for i in range(4)]
    y1 = b1.xor2(b1.xor2(b1.and2(x0, x1), x2), x3)
    c_pad = b1.build([b1.xor2(b1.xor2(y1, x0), x0)], prune=False)

    # Evasion 2: re-associate ((x2 ^ x3) ^ (x1 & x0))
    b2 = XAGBuilder(num_inputs=4, strash=False)
    x0, x1, x2, x3 = [b2.inp(i) for i in range(4)]
    c_assoc = b2.build([b2.xor2(b2.xor2(x2, x3), b2.and2(x1, x0))], prune=False)

    # Evasion 3: rewrite AND(x0, x1) as XOR(AND(x0, !x1), x0)
    b3 = XAGBuilder(num_inputs=4, strash=False)
    x0, x1, x2, x3 = [b3.inp(i) for i in range(4)]
    and_alt = b3.xor2(b3.and2(x0, b3.inv(x1)), x0)
    c_pol = b3.build([b3.xor2(b3.xor2(and_alt, x2), x3)], prune=False)

    h0 = structural_hash(c_base)
    assert structural_hash(c_pad) == h0
    assert structural_hash(c_assoc) == h0
    assert structural_hash(c_pol) == h0


def test_deep_and_chain_no_recursion_error_and_bloat_and_dup_uid_guards():
    import pytest
    from gatezero.cec import check_equivalence
    from gatezero.circuit import CircuitMetrics, XAGBuilder
    from gatezero.incentive import _strictly_beats_baseline

    # 1. Valid 1,201-gate AND chain must not hit Python RecursionError in HybridPortfolioMiner
    b = XAGBuilder(num_inputs=4, strash=False)
    cur = b.inp(0)
    x1 = b.inp(1)
    for _ in range(1201):
        cur = b.and2(cur, x1)
    deep_circ = b.build([cur], prune=False)
    solved = HybridPortfolioMiner().solve(deep_circ)
    assert check_equivalence(deep_circ, solved).is_equivalent

    # 2. Hard 3x AND-count anti-bloat guard rejects 200x AND blowup even with lower depth
    base_m = CircuitMetrics(and_depth=10, and_count=20, xor_count=10, live_gates=30, total_gates=30)
    bloat_m = CircuitMetrics(and_depth=8, and_count=400, xor_count=10, live_gates=410, total_gates=410)
    assert not _strictly_beats_baseline(bloat_m, base_m)

    # 3. Conflict budget validation rejects non-positive budgets
    with pytest.raises(ValueError):
        check_equivalence(deep_circ, solved, conflict_budget=-1)

    # 4. Duplicate UIDs in score_epoch are rejected rather than overwriting weights_by_uid
    ch = generate_epoch_challenge(netuid=1, epoch=2, block_hash="0x00ff11", family="sbox_nonlinear")
    m3 = HybridPortfolioMiner().solve(ch.reference_circuit)
    c_hash = compute_solution_commit("hk_dup", ch.challenge_id, "n1", m3)
    subs = [
        MinerSubmission(uid=7, hotkey="hk_dup", solver_name="hybrid", commit_hash=c_hash, commit_order=1, nonce="n1", circuit=m3),
        MinerSubmission(uid=7, hotkey="hk_dup", solver_name="hybrid", commit_hash=c_hash, commit_order=2, nonce="n1", circuit=m3),
    ]
    rep = score_epoch(ch, subs)
    statuses = [e.status for e in rep.evaluations]
    assert statuses == ["OK", "INVALID_SCHEMA"]
    assert rep.weights_by_uid[7] == 1.0
