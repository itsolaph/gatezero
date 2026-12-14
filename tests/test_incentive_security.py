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
