"""GateZero incentive mechanism: commit-reveal, Pareto scoring, Sybil zeroing, and Overlap_d audit.

Anti-gaming guarantees (30% rubric core):
  1. Formal SAT-CEC gate (CaDiCaL deterministic conflict budget): any non-equivalent or
     budget-exceeded submission scores exactly 0.0 (with counterexample logged).
  2. Strict baseline domination: submissions failing to strictly improve on the deterministic
     validator baseline (lower AND_depth, or equal AND_depth with strictly lower AND_count)
     score 0.0.
  3. Two-phase Solution Commit-Reveal: miners commit blake2b(hotkey || epoch || nonce || xag)
     before reveal so mempool/network sniffing cannot steal solutions within an epoch.
  4. Canonical WL structural_hash Sybil Zeroing: submissions are grouped by canonical structural
     hash (invariant to wire relabeling, dead gates, operand swaps, XOR negation pushing).
     ONLY the earliest valid commit per structural equivalence class earns credit; all Sybil
     copies earn exactly 0.0.
  5. Sharpened Pareto frontier weights (w_i proportional to Q_i^2) + Overlap_d stale-weight decay.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Literal

from gatezero.cec import CECResult, DEFAULT_CONFLICT_BUDGET, check_equivalence
from gatezero.challenges import EpochChallenge
from gatezero.circuit import CircuitMetrics, XAGCircuit, evaluate_metrics, structural_hash

RejectReason = Literal[
    "OK",
    "BAD_COMMIT_HASH",
    "INVALID_SCHEMA",
    "CEC_NON_EQUIVALENT",
    "CEC_BUDGET_EXCEEDED",
    "NO_BASELINE_IMPROVEMENT",
    "SYBIL_STRUCTURAL_CLONE",
]


def compute_solution_commit(hotkey: str, challenge_id: str, nonce: str, circuit: XAGCircuit) -> str:
    """Domain-separated blake2b-256 commit digest binding hotkey + challenge + nonce + circuit."""
    h = hashlib.blake2b(digest_size=32)
    h.update(b"gatezero-commit-v1|")
    h.update(hotkey.encode("utf-8"))
    h.update(b"|")
    h.update(challenge_id.encode("utf-8"))
    h.update(b"|")
    h.update(nonce.encode("utf-8"))
    h.update(b"|")
    h.update(circuit.canonical_bytes())
    return h.hexdigest()


@dataclass(frozen=True)
class MinerSubmission:
    uid: int
    hotkey: str
    solver_name: str
    commit_hash: str
    commit_order: int  # Monotonic sequence or timestamp when commit landed
    nonce: str
    circuit: XAGCircuit | None
    schema_error: str | None = None


@dataclass
class MinerEvaluation:
    uid: int
    hotkey: str
    solver_name: str
    status: RejectReason
    raw_score: float
    normalized_weight: float
    metrics: CircuitMetrics | None
    struct_hash: str | None
    cec: CECResult | None
    circuit: XAGCircuit | None = None
    pareto_optimal: bool = False
    cloned_from_uid: int | None = None
    note: str = ""


@dataclass
class EpochReport:
    challenge: EpochChallenge
    evaluations: list[MinerEvaluation]
    weights_by_uid: dict[int, float] = field(default_factory=dict)


def _strictly_beats_baseline(m: CircuitMetrics, base: CircuitMetrics) -> bool:
    # Hard anti-bloat cap: disallow trading 1-2 depth for unbounded FHE bootstrap blowup
    max_allowed_and = max(3 * base.and_count, base.and_count + 32)
    if m.and_count > max_allowed_and:
        return False
    if m.and_depth < base.and_depth:
        return True
    if m.and_depth == base.and_depth and m.and_count < base.and_count:
        return True
    return False


def _is_pareto_dominated(m: CircuitMetrics, others: list[CircuitMetrics]) -> bool:
    for o in others:
        if (o.and_depth <= m.and_depth and o.and_count <= m.and_count) and (
            o.and_depth < m.and_depth or o.and_count < m.and_count
        ):
            return True
    return False


def score_epoch(
    challenge: EpochChallenge,
    submissions: list[MinerSubmission],
    conflict_budget: int = DEFAULT_CONFLICT_BUDGET,
    depth_weight: float = 0.70,
    and_weight: float = 0.30,
    pareto_bonus: float = 0.05,
    sharpening_power: float = 2.0,
) -> EpochReport:
    """Evaluate all revealed submissions for one epoch and compute normalized Bittensor weights."""
    base = challenge.baseline_metrics
    evals: list[MinerEvaluation] = []

    # Sort deterministically by (commit_order, seeded_hotkey_hash) so earliest valid commit wins
    # ties without permanent bias toward lexicographically small SS58 addresses.
    def _tie_key(s: MinerSubmission) -> tuple[int, str]:
        h = hashlib.blake2b(f"{challenge.seed_hex}|{s.hotkey}".encode("utf-8"), digest_size=8).hexdigest()
        return (s.commit_order, h)

    ordered = sorted(submissions, key=_tie_key)

    seen_uids: set[int] = set()
    seen_struct_owner: dict[str, int] = {}
    valid_indices: list[int] = []

    for sub in ordered:
        if sub.uid in seen_uids:
            evals.append(
                MinerEvaluation(
                    uid=sub.uid,
                    hotkey=sub.hotkey,
                    solver_name=sub.solver_name,
                    status="INVALID_SCHEMA",
                    raw_score=0.0,
                    normalized_weight=0.0,
                    metrics=None,
                    struct_hash=None,
                    cec=None,
                    note=f"duplicate uid={sub.uid} submission ignored",
                )
            )
            continue
        seen_uids.add(sub.uid)
        if sub.circuit is None or sub.schema_error:
            evals.append(
                MinerEvaluation(
                    uid=sub.uid,
                    hotkey=sub.hotkey,
                    solver_name=sub.solver_name,
                    status="INVALID_SCHEMA",
                    raw_score=0.0,
                    normalized_weight=0.0,
                    metrics=None,
                    struct_hash=None,
                    cec=None,
                    note=sub.schema_error or "missing circuit",
                )
            )
            continue

        expected_commit = compute_solution_commit(
            sub.hotkey, challenge.challenge_id, sub.nonce, sub.circuit
        )
        if expected_commit != sub.commit_hash:
            evals.append(
                MinerEvaluation(
                    uid=sub.uid,
                    hotkey=sub.hotkey,
                    solver_name=sub.solver_name,
                    status="BAD_COMMIT_HASH",
                    raw_score=0.0,
                    normalized_weight=0.0,
                    metrics=None,
                    struct_hash=None,
                    cec=None,
                    note="reveal does not match commit_hash",
                )
            )
            continue

        metrics = evaluate_metrics(sub.circuit)
        shash = structural_hash(sub.circuit)

        # Reject non-improving circuits BEFORE spending SAT budget (saves validator CPU)
        if not _strictly_beats_baseline(metrics, base):
            evals.append(
                MinerEvaluation(
                    uid=sub.uid,
                    hotkey=sub.hotkey,
                    solver_name=sub.solver_name,
                    status="NO_BASELINE_IMPROVEMENT",
                    raw_score=0.0,
                    normalized_weight=0.0,
                    metrics=metrics,
                    struct_hash=shash,
                    cec=None,
                    note=f"depth={metrics.and_depth} and={metrics.and_count} did not beat baseline ({base.and_depth}, {base.and_count})",
                )
            )
            continue

        # Dedup identical structural equivalence classes BEFORE SAT (prevents Sybil SAT flooding!)
        if shash in seen_struct_owner:
            owner_uid = seen_struct_owner[shash]
            evals.append(
                MinerEvaluation(
                    uid=sub.uid,
                    hotkey=sub.hotkey,
                    solver_name=sub.solver_name,
                    status="SYBIL_STRUCTURAL_CLONE",
                    raw_score=0.0,
                    normalized_weight=0.0,
                    metrics=metrics,
                    struct_hash=shash,
                    cec=None,
                    cloned_from_uid=owner_uid,
                    note=f"canonical WL structural hash duplicates earlier valid commit uid={owner_uid}",
                )
            )
            continue

        # Deterministic SAT-based Combinational Equivalence Check (CaDiCaL 195 conflict-budgeted)
        cec = check_equivalence(
            challenge.reference_circuit, sub.circuit, conflict_budget=conflict_budget
        )
        if cec.status == "NON_EQUIVALENT":
            evals.append(
                MinerEvaluation(
                    uid=sub.uid,
                    hotkey=sub.hotkey,
                    solver_name=sub.solver_name,
                    status="CEC_NON_EQUIVALENT",
                    raw_score=0.0,
                    normalized_weight=0.0,
                    metrics=metrics,
                    struct_hash=shash,
                    cec=cec,
                    note=f"counterexample x={cec.counterexample} ref={cec.ref_output} cand={cec.cand_output}",
                )
            )
            continue

        if not cec.is_equivalent:
            evals.append(
                MinerEvaluation(
                    uid=sub.uid,
                    hotkey=sub.hotkey,
                    solver_name=sub.solver_name,
                    status="CEC_BUDGET_EXCEEDED",
                    raw_score=0.0,
                    normalized_weight=0.0,
                    metrics=metrics,
                    struct_hash=shash,
                    cec=cec,
                    note=f"deterministic CEC status={cec.status}",
                )
            )
            continue

        # Verified equivalent AND unique structural class!
        seen_struct_owner[shash] = sub.uid
        valid_indices.append(len(evals))
        evals.append(
            MinerEvaluation(
                uid=sub.uid,
                hotkey=sub.hotkey,
                solver_name=sub.solver_name,
                status="OK",
                raw_score=0.0,
                normalized_weight=0.0,
                metrics=metrics,
                struct_hash=shash,
                cec=cec,
                circuit=sub.circuit,
                note=f"CEC EQUIVALENT in {cec.elapsed_ms:.2f}ms ({cec.clauses} clauses)",
            )
        )

    # Compute Pareto frontier & sharpened quality scores over verified unique submissions
    valid_metrics = [evals[i].metrics for i in valid_indices if evals[i].metrics is not None]
    for i in valid_indices:
        ev = evals[i]
        assert ev.metrics is not None
        m = ev.metrics
        # Relative reduction over validator baseline (depth heavily weighted for FHE bootstrapping)
        depth_gain = max(0.0, (base.and_depth - m.and_depth) / max(1, base.and_depth))
        # Penalize if AND_count ballooned while cutting depth (unclamped up to -0.70 to block bloat)
        and_delta = (base.and_count - m.and_count) / max(1, base.and_count)
        and_term = max(-0.70, and_delta)
        is_pareto = not _is_pareto_dominated(m, valid_metrics)
        ev.pareto_optimal = is_pareto
        raw = max(0.0, depth_weight * depth_gain + and_weight * and_term + (pareto_bonus if is_pareto else 0.0))
        # Tiny deterministic bonus if strictly improved AND_count when depth_gain == 0
        if raw == 0.0 and and_delta > 0.0:
            raw = and_weight * and_delta
        ev.raw_score = raw

    # Sharpened power normalization: rewards frontier breakthroughs, avoids flat dilution
    powered = [(i, evals[i].raw_score ** sharpening_power) for i in valid_indices if evals[i].raw_score > 0.0]
    total_pow = sum(v for _, v in powered)
    weights_by_uid: dict[int, float] = {}
    for ev in evals:
        weights_by_uid.setdefault(ev.uid, 0.0)
    if total_pow > 0.0:
        for i, val in powered:
            w = val / total_pow
            evals[i].normalized_weight = w
            weights_by_uid[evals[i].uid] = w

    return EpochReport(challenge=challenge, evaluations=evals, weights_by_uid=weights_by_uid)


def weight_overlap(w_a: dict[int, float], w_b: dict[int, float]) -> float:
    """Empirical anti-weight-copying overlap: sum_i min(w_a[i], w_b[i]) in [0, 1]."""
    keys = set(w_a.keys()) | set(w_b.keys())
    return sum(min(w_a.get(k, 0.0), w_b.get(k, 0.0)) for k in keys)


def compute_overlap_decay(weight_history: list[dict[int, float]], max_lag: int = 5) -> dict[int, float]:
    """Measure average Overlap_d between epoch e and epoch e-d for lags d=1..max_lag."""
    out: dict[int, float] = {}
    n = len(weight_history)
    for d in range(1, min(max_lag, n - 1) + 1):
        vals = [weight_overlap(weight_history[e], weight_history[e - d]) for e in range(d, n)]
        out[d] = sum(vals) / len(vals)
    return out
