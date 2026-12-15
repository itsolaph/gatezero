"""Deterministic FHE/MPC circuit challenge generator with invertible GF(2) affine masking.

Families (all seeded deterministically from netuid + epoch + chain block hash):
  1. fhe_comparator_relu  : Unoptimized ripple-chain k-bit magnitude comparators & ReLU muxes
                            (linear AND_depth = O(k), optimal prefix-tree AND_depth = O(log k)).
  2. gf2_multiplier       : Schoolbook finite-field GF(2^m) polynomial multipliers mod irreducible
                            poly (high AND_count = m^2, Karatsuba/distributive factoring cuts ANDs).
  3. sbox_nonlinear       : Cryptographic nonlinear layers (PRESENT / PRINCE / GIFT / SKINNY +
                            Keccak-chi) expressed in naive unfactored ANF (high AND_depth & AND_count).
  4. affine_masked_core   : Wraps any nonlinear core F(x) with random invertible linear maps
                            A, B in GL(n, F_2): G(x) = B * F(A*x ^ c) ^ d.
                            Because invertible F_2-linear transforms use ZERO AND gates, G(x) has
                            the EXACT SAME theoretical optimal (AND_depth, AND_count) as F(x)
                            while randomizing the truth table & topology across >2^(n^2 - 2)
                            variants — mathematically neutralizing lookup-table memorization!
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass
from typing import Literal

from gatezero.baseline import evaluate_baseline
from gatezero.circuit import (
    CircuitMetrics,
    XAGBuilder,
    XAGCircuit,
    evaluate_metrics,
    lit_is_neg,
    lit_wire,
)

ChallengeFamily = Literal[
    "fhe_comparator_relu",
    "gf2_multiplier",
    "sbox_nonlinear",
    "affine_masked_core",
]

ALL_FAMILIES: tuple[ChallengeFamily, ...] = (
    "fhe_comparator_relu",
    "gf2_multiplier",
    "sbox_nonlinear",
    "affine_masked_core",
)


@dataclass(frozen=True)
class EpochChallenge:
    challenge_id: str
    epoch: int
    netuid: int
    family: ChallengeFamily
    description: str
    seed_hex: str
    reference_circuit: XAGCircuit
    baseline_circuit: XAGCircuit
    reference_metrics: CircuitMetrics
    baseline_metrics: CircuitMetrics


def _epoch_rng(netuid: int, epoch: int, block_hash: str) -> tuple[random.Random, str]:
    seed_bytes = hashlib.blake2b(
        f"gatezero-v1:{netuid}:{epoch}:{block_hash}".encode("utf-8"),
        digest_size=32,
    ).digest()
    seed_hex = seed_bytes.hex()[:16]
    return random.Random(int.from_bytes(seed_bytes, "big")), seed_hex


def _and_chain_unbalanced(b: XAGBuilder, lits: list[int]) -> int:
    """Deliberately linear-depth left-to-right AND chain (mimics naive FHE transpiler output)."""
    if not lits:
        return 1
    acc = lits[0]
    for l in lits[1:]:
        acc = b.and2(acc, l)
    return acc


def _build_fhe_comparator_relu(rng: random.Random) -> tuple[XAGCircuit, str]:
    """Naive ripple-carry k-bit unsigned comparator + conditional mux (linear AND_depth)."""
    bits = rng.choice([5, 6, 7, 8])
    # Inputs: a[0..bits-1], b[0..bits-1] (LSB first)
    b = XAGBuilder(num_inputs=2 * bits, strash=False)
    a_lits = [b.inp(i) for i in range(bits)]
    b_lits = [b.inp(bits + i) for i in range(bits)]

    # Naive ripple less-than: lt_0 = (!a_0 & b_0); lt_i = (!a_i & b_i) ^ (eq_i & lt_{i-1})
    # where eq_i = !(a_i ^ b_i). Written with unfactored ripple chain -> high AND_depth!
    lt = b.and2(b.inv(a_lits[0]), b_lits[0])
    eq_prefix = b.inv(b.xor2(a_lits[0], b_lits[0]))
    for i in range(1, bits):
        g_i = b.and2(b.inv(a_lits[i]), b_lits[i])
        p_i = b.inv(b.xor2(a_lits[i], b_lits[i]))
        lt = b.xor2(g_i, b.and2(p_i, lt))
        eq_prefix = b.and2(eq_prefix, p_i)

    # Also output max(a, b) lower 2 bits via mux (real FHE ReLU/argmax pattern)
    out0 = lt
    out1 = eq_prefix
    out2 = b.mux(lt, b_lits[bits - 1], a_lits[bits - 1])
    out3 = b.mux(lt, b_lits[bits - 2], a_lits[bits - 2])
    circ = b.build([out0, out1, out2, out3], prune=True)
    return circ, f"FHE {bits}-bit ripple comparator + argmax mux (linear AND depth -> prefix-tree reducible)"


def _build_gf2_multiplier(rng: random.Random) -> tuple[XAGCircuit, str]:
    """Unfactored schoolbook GF(2^m) polynomial multiplier + redundant product chains."""
    # Irreducible polynomials over GF(2)
    polys = {
        4: [0, 1, 4],        # x^4 + x + 1
        5: [0, 2, 5],        # x^5 + x^2 + 1
        6: [0, 1, 6],        # x^6 + x + 1
    }
    m = rng.choice([4, 5, 6])
    mod_terms = polys[m]

    b = XAGBuilder(num_inputs=2 * m, strash=False)
    x = [b.inp(i) for i in range(m)]
    y = [b.inp(m + i) for i in range(m)]

    # Raw polynomial product degree 0..2m-2 (m^2 AND gates, unshared common factors)
    raw: list[list[int]] = [[] for _ in range(2 * m - 1)]
    for i in range(m):
        for j in range(m):
            raw[i + j].append(b.and2(x[i], y[j]))

    # Reduce high degrees >= m mod irreducible polynomial
    for deg in range(2 * m - 2, m - 1, -1):
        shift = deg - m
        for t in mod_terms:
            if t < m:
                raw[t + shift].extend(raw[deg])
        raw[deg] = []

    outs = [b.xor_many(raw[k]) for k in range(m)]

    # Add a degree-3 verification parity bit built as unbalanced AND chain over low bits
    # (gives both AND_count factoring AND AND_depth balancing opportunity!)
    prod_chain = _and_chain_unbalanced(b, [outs[0], outs[1], outs[2], outs[3]])
    outs.append(b.xor2(prod_chain, outs[m - 1]))

    circ = b.build(outs, prune=True)
    return circ, f"GF(2^{m}) schoolbook multiplier + nonlinear check (distributive factoring & depth reducible)"


# Standard cryptographic 4-bit S-box lookup tables (public domain cryptographic specifications)
_SBOX_TABLES: dict[str, list[int]] = {
    "PRESENT": [0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2],
    "PRINCE":  [0xB, 0xF, 0x3, 0x2, 0xA, 0xC, 0x9, 0x1, 0x6, 0x7, 0x8, 0x0, 0xE, 0x5, 0xD, 0x4],
    "GIFT":    [0x1, 0xA, 0x4, 0xC, 0x6, 0xF, 0x3, 0x9, 0x2, 0xD, 0xB, 0x7, 0x5, 0x0, 0x8, 0xE],
    "SKINNY":  [0xC, 0x6, 0x9, 0x0, 0x1, 0xA, 0x2, 0xB, 0x3, 0x8, 0x5, 0xD, 0x4, 0xE, 0x7, 0xF],
}


def _mobius_anf(truth_table: list[int], n: int) -> list[int]:
    """Compute Algebraic Normal Form (ANF) coefficients of an n-bit Boolean function via Mobius transform."""
    anf = list(truth_table)
    for i in range(n):
        step = 1 << i
        for mask in range(1 << n):
            if mask & step:
                anf[mask] ^= anf[mask ^ step]
    return anf


def _build_sbox_anf_unoptimized(b: XAGBuilder, in_lits: list[int], table: list[int]) -> list[int]:
    """Emit naive unfactored ANF (expanded monomials as linear AND chains) for a 4-bit S-box."""
    n = len(in_lits)
    outs: list[int] = []
    for bit in range(n):
        tt = [(table[x] >> bit) & 1 for x in range(1 << n)]
        anf = _mobius_anf(tt, n)
        terms: list[int] = []
        for mask, coeff in enumerate(anf):
            if not coeff:
                continue
            if mask == 0:
                terms.append(1)
            else:
                vars_in_monomial = [in_lits[j] for j in range(n) if (mask >> j) & 1]
                terms.append(_and_chain_unbalanced(b, vars_in_monomial))
        outs.append(b.xor_many(terms))
    return outs


def _build_sbox_nonlinear(rng: random.Random) -> tuple[XAGCircuit, str]:
    """Two-round or parallel S-box nonlinear FHE layer in naive unfactored ANF."""
    name1 = rng.choice(list(_SBOX_TABLES.keys()))
    name2 = rng.choice(list(_SBOX_TABLES.keys()))
    # 8-input parallel S-box + nonlinear cross-mixing (classic SPN / FHE block primitive)
    b = XAGBuilder(num_inputs=8, strash=False)
    xs = [b.inp(i) for i in range(8)]
    y1 = _build_sbox_anf_unoptimized(b, xs[:4], _SBOX_TABLES[name1])
    y2 = _build_sbox_anf_unoptimized(b, xs[4:], _SBOX_TABLES[name2])

    # Cross-layer Keccak-chi style nonlinear mix on top of half the outputs -> pushes depth to 5-6
    mixed: list[int] = []
    for i in range(4):
        c_i = b.xor2(y1[i], b.and2(b.inv(y2[(i + 1) % 4]), y2[(i + 2) % 4]))
        mixed.append(c_i)
    circ = b.build(y1[:2] + mixed + y2[2:], prune=True)
    return circ, f"FHE SPN nonlinear layer ({name1} + {name2} + chi-mix) in unfactored ANF"


def _is_full_rank_gf2(rows: list[int], n: int) -> bool:
    """Check whether an n x n binary matrix (stored as n bitmask rows) is invertible over GF(2)."""
    basis = list(rows)
    for col in range(n):
        pivot = -1
        bit = 1 << col
        for r in range(col, n):
            if basis[r] & bit:
                pivot = r
                break
        if pivot < 0:
            return False
        if pivot != col:
            basis[col], basis[pivot] = basis[pivot], basis[col]
        p_row = basis[col]
        for r in range(col + 1, n):
            if basis[r] & bit:
                basis[r] ^= p_row
    return True


def _random_invertible_gf2_matrix(n: int, rng: random.Random) -> list[list[int]]:
    """Sample a uniformly random invertible n x n matrix from GL(n, F_2).

    Acceptance probability prod_{k=1..n}(1 - 2^-k) > 0.2887 for all n >= 1 (~3.5 draws expected).
    """
    mask = (1 << n) - 1
    while True:
        row_masks = [rng.getrandbits(n) & mask for _ in range(n)]
        if _is_full_rank_gf2(row_masks, n):
            return [[(rm >> c) & 1 for c in range(n)] for rm in row_masks]


def _apply_affine_layer(
    b: XAGBuilder,
    lits: list[int],
    mat: list[list[int]],
    bias: list[int],
) -> list[int]:
    """Apply y = M * lits ^ bias purely with XOR/NOT (0 AND gates, 0 AND depth)."""
    out: list[int] = []
    for row, c in zip(mat, bias):
        terms = [lits[j] for j, bit in enumerate(row) if bit]
        val = b.xor_many(terms)
        if c:
            val = b.inv(val)
        out.append(val)
    return out


def wrap_with_invertible_affine_masks(core: XAGCircuit, rng: random.Random) -> XAGCircuit:
    """Wrap `core` with random invertible F_2 affine input & output layers: B * F(A*x ^ c) ^ d.

    Zero AND gates and zero AND depth are added; theoretical optimal multiplicative complexity
    is strictly invariant while completely randomizing the truth table & topology.
    """
    n_in = core.num_inputs
    n_out = len(core.outputs)
    a_mat = _random_invertible_gf2_matrix(n_in, rng)
    c_bias = [rng.randint(0, 1) for _ in range(n_in)]
    b_mat = _random_invertible_gf2_matrix(n_out, rng)
    d_bias = [rng.randint(0, 1) for _ in range(n_out)]

    b = XAGBuilder(num_inputs=n_in, strash=False)
    raw_in = [b.inp(i) for i in range(n_in)]
    masked_in = _apply_affine_layer(b, raw_in, a_mat, c_bias)

    # Splice core gates on top of masked_in
    wire_map: list[int] = [0] + masked_in

    def mapped(lit: int) -> int:
        v = wire_map[lit_wire(lit)]
        return (v ^ 1) if lit_is_neg(lit) else v

    for gate in core.gates:
        ma = mapped(gate.a)
        mb = mapped(gate.b)
        if gate.op == "AND":
            wire_map.append(b.and2(ma, mb))
        else:
            wire_map.append(b.xor2(ma, mb))

    core_outs = [mapped(olit) for olit in core.outputs]
    masked_outs = _apply_affine_layer(b, core_outs, b_mat, d_bias)
    return b.build(masked_outs, prune=True)


def _build_affine_masked_core(rng: random.Random) -> tuple[XAGCircuit, str]:
    inner_choice = rng.choice(["sbox", "comp", "gf2"])
    if inner_choice == "sbox":
        core, desc = _build_sbox_nonlinear(rng)
    elif inner_choice == "comp":
        core, desc = _build_fhe_comparator_relu(rng)
    else:
        core, desc = _build_gf2_multiplier(rng)
    masked = wrap_with_invertible_affine_masks(core, rng)
    return masked, f"Affine-masked GL(n,F2) anti-lookup wrapper over [{desc}]"


def generate_epoch_challenge(
    netuid: int,
    epoch: int,
    block_hash: str,
    family: ChallengeFamily | None = None,
) -> EpochChallenge:
    """Deterministically build the epoch's FHE/MPC circuit challenge + validator baseline."""
    rng, seed_hex = _epoch_rng(netuid, epoch, block_hash)
    # Seeded pseudo-random family selection prevents periodic Overlap_4 resonance
    chosen_family: ChallengeFamily = family or rng.choice(ALL_FAMILIES)

    if chosen_family == "fhe_comparator_relu":
        ref, desc = _build_fhe_comparator_relu(rng)
    elif chosen_family == "gf2_multiplier":
        ref, desc = _build_gf2_multiplier(rng)
    elif chosen_family == "sbox_nonlinear":
        ref, desc = _build_sbox_nonlinear(rng)
    else:
        ref, desc = _build_affine_masked_core(rng)

    ref_metrics = evaluate_metrics(ref)
    base_circ, base_metrics = evaluate_baseline(ref)
    cid = f"gz-n{netuid}-e{epoch}-{chosen_family[:4]}-{seed_hex[:8]}"

    return EpochChallenge(
        challenge_id=cid,
        epoch=epoch,
        netuid=netuid,
        family=chosen_family,
        description=desc,
        seed_hex=seed_hex,
        reference_circuit=ref,
        baseline_circuit=base_circ,
        reference_metrics=ref_metrics,
        baseline_metrics=base_metrics,
    )
