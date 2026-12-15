# GateZero: Incentive Mechanism & Verification Architecture

## 1. Computational Asymmetry

In Boolean Fully Homomorphic Encryption (FHE — TFHE-rs, Concrete, BGV/BFV) and Multi-Party Computation (MPC — GMW, Garbled Circuits), linear operations (`XOR`, `NOT`) incur negligible cost, whereas every sequential nonlinear `AND` gate increments **multiplicative depth (`AND_depth`)**, forcing expensive ciphertext bootstrapping or interactive network rounds.

Minimizing `(AND_depth, AND_count)` over an **XOR-And Graph (XAG)** is $\Sigma_2^P$/NP-hard, leaving miners an unbounded algorithmic frontier (prefix-tree transformations, Boyar–Peralta straight-line program heuristics, bilinear/recursive Karatsuba decomposition, exact local $k$-cut resynthesis, e-graph equality saturation, or GPU-accelerated search).

Conversely, verifying bit-for-bit functional equivalence of a miner's submitted XAG $C_{\text{cand}}$ against the epoch reference circuit $C_{\text{ref}}$ across **all $2^n$ input assignments** is fast and exact on commodity CPU via SAT-based Combinational Equivalence Checking (CEC) using Tseitin miter encoding and **PySAT CaDiCaL 195**.

## 2. Deterministic Verification & `vtrust` Convergence

Wall-clock timeouts break Bittensor validator consensus (`vtrust`) because fast and slow validators disagree near the boundary. GateZero replaces wall-clock timeouts with a **deterministic conflict budget**:

```python
solver.conf_budget(conflict_budget)
sat = solver.solve_limited(expect_interrupt=True)
```

Every validator executing the same CaDiCaL 195 build and deterministic miter CNF reaches the **bit-identical verdict** (`EQUIVALENT`, `NON_EQUIVALENT` with concrete counterexample $x^*$, or `BUDGET_EXCEEDED`) regardless of CPU clock speed or system load.

## 3. Anti-Memorization via $GL(n, \mathbb{F}_2)$ Affine Masking

Static cryptographic benchmarks (e.g., standard 4-bit S-boxes or fixed comparators) are vulnerable to offline lookup-table memorization. The `affine_masked_core` family neutralizes memorization by wrapping nonlinear primitives $F: \mathbb{F}_2^n \to \mathbb{F}_2^m$ in fresh epoch-seeded random invertible affine maps:

$$G(x) = B \cdot F(A x \oplus c) \oplus d, \quad A \in GL(n, \mathbb{F}_2),\; B \in GL(m, \mathbb{F}_2)$$

**Theorem (Multiplicative Invariance):** Because $A x \oplus c$ and $B y \oplus d$ consist solely of `XOR` and `NOT` gates, wrapping $F$ adds exactly **0 `AND_depth`** and **0 `AND_count`**. Every optimal synthesis solution for $F$ induces an equal-cost solution for $G$, while the truth table and gate topology are randomized across $|GL(n, \mathbb{F}_2)| \cdot 2^n > 2^{n^2 - 2}$ distinct functions per epoch.

## 4. Five-Layer Anti-Gaming Pipeline

For every epoch $e$ seeded deterministically from `(netuid, epoch, block_hash)`:

1. **Data-Only Schema Gate ($O(|V|)$):** Miners return pure JSON topological XAG netlists (`MAX_GATES = 4096`, acyclic wire ordering). Validators never execute untrusted miner code.
2. **Two-Phase Solution Commit-Reveal:** In Phase 1 (`/v1/commit`), miners commit `blake2b256("gatezero-commit-v1|" || hotkey || "|" || challenge_id || "|" || nonce || "|" || canonical_bytes(C))` before Phase 2 (`/v1/reveal`), blocking same-epoch mempool/network solution sniffing.
3. **Strict Validator Baseline Guard:** Validators run a deterministic structural-hashing baseline `B(C_ref)`. Any submission failing `AND_depth < base_depth` or `(AND_depth == base_depth and AND_count < base_and)` is rejected (`NO_BASELINE_IMPROVEMENT`, weight `0.0`) before touching SAT.
4. **Canonical Structural-Hash Sybil Zeroing:** Before SAT, each circuit is pruned, structurally hashed, XOR-negation-canonicalized, and bottom-up Merkle-hashed into `structural_hash(C)`. Wire relabeling, commutative operand swaps, XOR negation pushing, and dead decoy gates all collapse to the exact same digest. Only the **earliest valid commit** per structural class receives credit; every later Sybil clone scores **`0.0` (`SYBIL_STRUCTURAL_CLONE`)** without wasting validator SAT cycles.
5. **Formal SAT-CEC + Sharpened Pareto Frontier Scoring:**
   - Surviving unique candidates are checked via conflict-budgeted CaDiCaL 195 (`UNSAT` required; `SAT` yields concrete counterexample `x*` and weight `0.0`).
   - Quality score for verified miner $i$:
     $$Q_i = \max\!\left(0,\; 0.70 \cdot \frac{d_{\text{base}} - d_i}{\max(1, d_{\text{base}})} + 0.30 \cdot \max\!\left(-0.25, \frac{a_{\text{base}} - a_i}{\max(1, a_{\text{base}})}\right) + 0.05 \cdot \mathbb{I}[\text{Pareto}(i)]\right)$$
   - Normalized emission weights apply quadratic sharpening $w_i = Q_i^2 / \sum_j Q_j^2$, rewarding genuine Pareto frontier breakthroughs rather than flat dilution.
   - Rotating multi-family epochs + native Bittensor v11 `CommitWeights` suppress weight-copying validators, audited empirically via lag-$d$ weight overlap $\text{Overlap}_d = \frac{1}{E-d}\sum_{e=d}^{E-1} \sum_i \min(w_{e,i}, w_{e-d,i})$.

## 5. Native Bittensor v11 Architecture

GateZero targets **Bittensor v11** natively (no deprecated `Synapse`, `Axon`, or `Dendrite` wrappers):

- **Authenticated Transport:** Standard FastAPI HTTP endpoints (`/health`, `/v1/commit`, `/v1/reveal`) verified with `bittensor.http_auth.verify(..., expected_crypto_type=bt.CRYPTO_SR25519, require_receiver=True)` and replay-protected via `InMemoryNonceStore`.
- **Metagraph Discovery:** Live discovery via `Subtensor.subnets.metagraph(netuid)` (`ServeAxon` endpoints on-chain, plus optional `--local-endpoints` mapping bound to live on-chain hotkeys for private testnet validation).
- **On-Chain Weights:** Submits normalized weights through `bt.CommitWeights` (default for commit-reveal subnets) with `--no-commit-reveal` fallback to `bt.SetWeights`, recording structured verification receipts via `--receipt-out`.

## 6. Reference Solver Differentiation

| Miner | Core Algorithmic Passes | Target Strength |
| --- | --- | --- |
| `AlgebraicTreeMiner` | Huffman depth-optimal AND-tree balancing + ripple carry prefix-tree collapse | Cuts `fhe_comparator_relu` depth $O(k) \to O(\lceil \log_2 k \rceil)$ |
| `DistributiveFactorMiner` | GF(2) distributive product factoring + Level-1 bilinear Karatsuba pair-sharing | Cuts `gf2_multiplier` AND gates $m^2 \to m(m+1)/2$ |
| `HybridPortfolioMiner` | Full portfolio: prefix-tree + affine-cut 4-var Davio resynthesis + Level-2 recursive Karatsuba + distributive factoring + CaDiCaL self-check | Dominates Pareto frontier across all 4 families including `affine_masked_core` |

## 7. Verified 12-Epoch Benchmark (`gatezero demo --epochs 12`)

Measured on CPU (`Python 3.12`, `bittensor==11.3.11`, `python-sat==1.9.dev27` CaDiCaL 195). Across all 12 epochs, **every Sybil clone, non-equivalent cheater, and lazy baseline copy received weight `0.000`**.

| Epoch | Family | Baseline (`D / AND`) | `AlgebraicTree` (`D / AND`, w) | `Distributive` (`D / AND`, w) | `HybridPortfolio` (`D / AND`, w) | Best Reduction | CaDiCaL CEC |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| 0 | `fhe_comparator_relu` | `9 / 24` | `4 / 30` (`0.573`) | `9 / 24` (`0.000`) | `4 / 31` (`0.427`) | **−55.6% depth** | `0.9–1.4 ms` |
| 1 | `gf2_multiplier` ($m=4$) | `4 / 19` | `3 / 19` (`0.142`) | `3 / 13` (`0.337`) | `3 / 12` (`0.521`) | **−25% depth, −36.8% AND** | `4.5–7.9 ms` |
| 2 | `sbox_nonlinear` | `3 / 22` | `3 / 22` (`0.000`) | `3 / 21` (`0.080`) | `2 / 27` (`0.920`) | **−33.3% depth** | `4.5–5.6 ms` |
| 3 | `affine_masked_core` ($GF(2^4)$) | `4 / 19` | `3 / 19` (`0.142`) | `3 / 13` (`0.337`) | `3 / 12` (`0.521`) | **−25% depth, −36.8% AND** | `8.2–11.3 ms` |
| 4 | `fhe_comparator_relu` | `8 / 21` | `4 / 33` (`0.308`) | `8 / 21` (`0.000`) | `3 / 28` (`0.692`) | **−62.5% depth** | `0.9–1.5 ms` |
| 5 | `gf2_multiplier` ($m=6$) | `4 / 39` | `3 / 39` (`0.124`) | `3 / 24` (`0.341`) | `3 / 21` (`0.535`) | **−25% depth, −46.2% AND** | `39.8–154.0 ms` |
| 7 | `affine_masked_core` (S-box) | `3 / 22` | `3 / 22` (`0.000`) | `3 / 20` (`0.121`) | `2 / 34` (`0.879`) | **−33.3% depth** | `13.8–19.4 ms` |
| 9 | `gf2_multiplier` ($m=5$) | `4 / 28` | `3 / 28` (`0.134`) | `3 / 18` (`0.349`) | `3 / 17` (`0.516`) | **−25% depth, −39.3% AND** | `15.3–28.3 ms` |
| 11 | `affine_masked_core` (S-box) | `3 / 19` | `3 / 19` (`0.000`) | `3 / 19` (`0.000`) | `2 / 27` (`1.000`) | **−33.3% depth** | `12.1 ms` |

Notice Epochs 1 and 3: wrapping the $GF(2^4)$ multiplier inside fresh invertible $GL(8, \mathbb{F}_2)$ affine layers yields the **exact same** `(3 / 19 -> 3 / 13 -> 3 / 12)` solver separation and `(0.142, 0.337, 0.521)` weights, empirically confirming the Affine-Mask Invariance Theorem while neutralizing truth-table memorization.

