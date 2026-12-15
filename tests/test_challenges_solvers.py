"""Tests for all 4 FHE challenge families, affine-mask invariance, and diverse solvers."""

import random

from gatezero.cec import check_equivalence
from gatezero.challenges import ALL_FAMILIES, generate_epoch_challenge, wrap_with_invertible_affine_masks
from gatezero.circuit import evaluate_metrics, simulate_single
from gatezero.solvers import (
    AlgebraicTreeMiner,
    DistributiveFactorMiner,
    HybridPortfolioMiner,
    pass_karatsuba_bilinear,
)


def test_all_four_families_generated_deterministically():
    for idx, fam in enumerate(ALL_FAMILIES):
        c1 = generate_epoch_challenge(netuid=42, epoch=idx, block_hash="0xabc123", family=fam)
        c2 = generate_epoch_challenge(netuid=42, epoch=idx, block_hash="0xabc123", family=fam)
        assert c1.challenge_id == c2.challenge_id
        assert c1.reference_circuit.canonical_bytes() == c2.reference_circuit.canonical_bytes()
        assert check_equivalence(c1.reference_circuit, c1.baseline_circuit).is_equivalent


def test_affine_mask_adds_zero_and_depth_and_zero_and_gates():
    ch = generate_epoch_challenge(netuid=1, epoch=0, block_hash="0xdeadbeef", family="sbox_nonlinear")
    m_core = evaluate_metrics(ch.reference_circuit)
    masked = wrap_with_invertible_affine_masks(ch.reference_circuit, random.Random(1234))
    m_masked = evaluate_metrics(masked)

    # Exact theorem: invertible F_2 affine layers add 0 AND depth and 0 AND gates!
    assert m_masked.and_depth == m_core.and_depth
    assert m_masked.and_count == m_core.and_count

    # And the truth table IS scrambled (not identical to unmasked core)
    disagrees = any(
        simulate_single(ch.reference_circuit, [(v >> i) & 1 for i in range(ch.reference_circuit.num_inputs)])
        != simulate_single(masked, [(v >> i) & 1 for i in range(masked.num_inputs)])
        for v in range(16)
    )
    assert disagrees


def test_hybrid_portfolio_miner_beats_baseline_and_passes_formal_cec_all_families():
    solvers = [AlgebraicTreeMiner(), DistributiveFactorMiner(), HybridPortfolioMiner()]
    hybrid = HybridPortfolioMiner()

    for idx, fam in enumerate(ALL_FAMILIES):
        ch = generate_epoch_challenge(netuid=7, epoch=idx + 10, block_hash=f"0xblock{idx}", family=fam)
        base_m = ch.baseline_metrics

        for solver in solvers:
            sol = solver.solve(ch.reference_circuit)
            cec = check_equivalence(ch.reference_circuit, sol)
            assert cec.is_equivalent, f"{solver.name} broke equivalence on {fam}: {cec}"

        best_sol = hybrid.solve(ch.reference_circuit)
        best_m = evaluate_metrics(best_sol)
        improved = (best_m.and_depth < base_m.and_depth) or (
            best_m.and_depth == base_m.and_depth and best_m.and_count < base_m.and_count
        )
        assert improved, f"Hybrid miner failed to beat baseline on {fam}: base={base_m}, got={best_m}"


def test_karatsuba_bilinear_cuts_gf2_multiplier_ands_and_passes_cec():
    """Verify Level-1 and Level-2 Karatsuba cut GF(2^m) AND gates dramatically and stay UNSAT-equivalent."""
    for epoch in range(20, 26):
        ch = generate_epoch_challenge(netuid=3, epoch=epoch, block_hash=f"0xkarat{epoch}", family="gf2_multiplier")
        base_m = ch.baseline_metrics

        k1 = pass_karatsuba_bilinear(ch.reference_circuit, recursive_level2=False)
        k2 = pass_karatsuba_bilinear(ch.reference_circuit, recursive_level2=True)
        assert check_equivalence(ch.reference_circuit, k1).is_equivalent
        assert check_equivalence(ch.reference_circuit, k2).is_equivalent

        m1 = evaluate_metrics(k1)
        m2 = evaluate_metrics(k2)
        # Level-1 Karatsuba must slash AND_count by at least 25% on GF(2^m) multipliers
        assert m1.and_count <= int(base_m.and_count * 0.75), f"L1 weak: base={base_m}, k1={m1}"
        # Level-2 recursive Karatsuba must be strictly <= Level-1 AND_count and same or lower depth
        assert m2.and_count <= m1.and_count
        assert m2.and_depth <= base_m.and_depth

        # Also verify Karatsuba penetrates random invertible GL(n, F_2) affine masking!
        masked = wrap_with_invertible_affine_masks(ch.reference_circuit, random.Random(500 + epoch))
        masked_base = evaluate_metrics(masked)
        masked_k2 = pass_karatsuba_bilinear(masked, recursive_level2=True)
        assert check_equivalence(masked, masked_k2).is_equivalent
        assert evaluate_metrics(masked_k2).and_count < masked_base.and_count


def test_solver_hierarchy_separates_miners_on_gf2():
    """Verify HybridPortfolioMiner strictly improves AND_count vs AlgebraicTreeMiner on GF(2^m)."""
    ch = generate_epoch_challenge(netuid=5, epoch=1, block_hash="0xsep", family="gf2_multiplier")
    m_alg = evaluate_metrics(AlgebraicTreeMiner().solve(ch.reference_circuit))
    m_dis = evaluate_metrics(DistributiveFactorMiner().solve(ch.reference_circuit))
    m_hyb = evaluate_metrics(HybridPortfolioMiner().solve(ch.reference_circuit))
    assert m_dis.and_count < m_alg.and_count
    assert m_hyb.and_count <= m_dis.and_count
    assert m_hyb.and_depth <= m_alg.and_depth
