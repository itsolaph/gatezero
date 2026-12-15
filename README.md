# GateZero

**Formally-verified, minimum-multiplicative-depth Boolean / XAG circuit synthesis subnet for FHE and MPC on Bittensor v11.**

## Why GateZero Exists

In Fully Homomorphic Encryption (**FHE** — TFHE-rs, Zama Concrete, BGV/BFV Boolean) and Multi-Party Computation (**MPC** — GMW / Garbled Circuits), linear gates (`XOR`, `NOT`) are nearly free, while every sequential `AND` gate increases **multiplicative depth (`AND_depth`)**, triggering costly bootstrapping or network communication rounds (100x–10,000x overhead).

Minimizing multiplicative depth and multiplicative complexity (`AND_count`) over **XOR-And Graphs (XAGs)** is $\Sigma_2^P$/NP-hard — miners can apply arbitrary heuristics, prefix-tree transformations, Boyar–Peralta factoring, e-graph rewriting, or GPU-accelerated search. Yet verifying that a miner's circuit is bit-for-bit functionally identical to the reference specification across **all $2^n$ inputs** is **100% decidable in milliseconds on CPU** via SAT-based Combinational Equivalence Checking (CEC).

## Incentive Mechanism & Anti-Gaming Design

| Threat | GateZero Defense |
| --- | --- |
| **Fake / non-equivalent circuits** | Exact Tseitin-miter SAT proof via **PySAT CaDiCaL 195**. `UNSAT` proves equivalence over all $2^n$ inputs; `SAT` returns a concrete verified counterexample input vector `x*` and assigns weight `0.0`. |
| **Validator clock-speed divergence (`vtrust` break)** | Verification enforces a **deterministic conflict budget** (`solver.conf_budget(...)` + `solve_limited()`) rather than a wall-clock timeout. Every validator reaches the bit-identical verdict regardless of CPU speed. |
| **Sandbox DoS / untrusted code execution** | Miners submit **data-only** topological XAG JSON netlists (`MAX_GATES=4096`), validated in $O(|V|)$ before SAT. Validators never execute miner code. |
| **Lookup-table / S-box memorization** | `affine_masked_core` wraps nonlinear primitives in random invertible $\mathbb{F}_2$ affine layers $G(x) = B \cdot F(Ax \oplus c) \oplus d$. Because invertible $\mathbb{F}_2$-linear maps use **0 AND gates**, optimal `(AND_depth, AND_count)` is strictly invariant while randomizing the truth table across $>2^{n^2 - 2}$ distinct instances. |
| **Same-epoch solution sniffing** | Two-phase **Solution Commit-Reveal**: miners commit `blake2b(hotkey \|\| challenge_id \|\| nonce \|\| canonical_xag)` before revealing. |
| **Sybil clones (wire relabeling, XOR padding, AND polarity flips)** | Bitset-backed GF(2) XOR-cone flattening + positive-polarity AND canonicalization (`structural_hash`) collapses wire relabeling, operand swaps, dead gates, redundant XOR chains `(y ^ x) ^ x`, and complementary AND rewrites `AND(a, !b) ^ a` to the exact same digest. **Earliest arriving valid commit wins the structural class; all later clones score `0.0`.** |
| **Baseline free-riding & AND-count bloat** | Validators run a deterministic structural-hashing baseline (`baseline_optimize`). Submissions failing to strictly improve on `(AND_depth, AND_count)` or exceeding the hard $3\times$ AND-count anti-bloat cap score `0.0` before touching SAT. |
| **Validator weight-copying** | Native Bittensor v11 `CommitWeights` support + seeded pseudo-random multi-family challenges + empirical `Overlap_d` stale-weight decay audit. |

## Quickstart (One-Command Verified Demo)

Requires Python 3.11+ (tested on Python 3.12 with `bittensor==11.3.11` and `python-sat==1.9.dev27`).

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Run the full unit, CEC, anti-gaming, and Bittensor v11 http_auth test suite
pytest -v

# Run an 8-epoch verified demo (3 honest diverse miners + Sybil cloner + cheater + lazy baseline)
gatezero demo --epochs 8 --html artifacts/gatezero_dashboard.html
```

## Live Bittensor Testnet Deployment (`NetUID 724`)

GateZero is live and verified on **Bittensor Testnet** (`subtensor` network `test`, **`NetUID 724`**, `state = STARTED`, `commit_reveal_weights_enabled = True`):

| Step | On-Chain Extrinsic | Verified Result |
| --- | --- | --- |
| Subnet creation (`UID 0` validator) | `8662910-0007` | `RegisterSubnet` (`NetUID 724`) |
| Subnet activation | `8662925-0006` | `StartCall` (`SubnetLifecycleState.STARTED`) |
| On-chain identity | `8662928-0006` | `SetSubnetIdentity` (`GateZero`) |
| Registration burn tuning | `8662934-0007` | `SetHyperparameter(burn_half_life=10)` |
| Miner UID registrations (`UID 1..3`) | `8662982-0008`, `8662988-0008`, `8662994-0008` | `BurnedRegister` (`AlgebraicTree`, `DistributiveFactor`, `HybridPortfolio`) |
| Live validator round (`CommitWeights`) | `8663013-0007` | `SubtensorModule.TimelockedWeightsCommitted` (`reveal_round = 34833346`, block hash `0x4eb3057f...92f15b`) |

In live Testnet round `gz-n724-e86630-sbox-636dcfbf` (block `8663012`, `sbox_nonlinear`, baseline `AND_depth=3, AND=20`): `UID 1` scored `0.0000` (`NO_BASELINE_IMPROVEMENT`), `UID 2` scored `0.1285` (`3 / 18`, CaDiCaL `EQUIVALENT` in `3.20 ms`), and `UID 3` scored `0.8715` (`2 / 27`, CaDiCaL `EQUIVALENT` in `4.97 ms`), committed on-chain via DRAND timelocked `CommitWeights`.

Verify the live Testnet metagraph read-only at any time:

```bash
gatezero testnet-status --network test --netuid 724
```

## Bittensor v11 Native Networking & Testnet Deployment

GateZero is built natively for **Bittensor v11** (which replaced legacy `Axon`/`Dendrite`/`Synapse` wrappers with standard HTTP services authenticated via `bittensor.http_auth` and advertised via `ServeAxon`):

```bash
# 1. Verify Bittensor Testnet connectivity & current subnet registration burn cost
gatezero testnet-status --network test
btcli -n test subnet create-cost

# 2. Create wallets (owner, validator, miner)
btcli wallet new-coldkey --wallet owner
btcli wallet new-coldkey --wallet validator
btcli wallet new-hotkey  --wallet validator --wallet-hotkey default
btcli wallet new-coldkey --wallet miner
btcli wallet new-hotkey  --wallet miner --wallet-hotkey default

# 3. After funding owner with test TAO, create a Testnet subnet & register hotkeys
btcli -n test subnet create   --wallet owner
btcli -n test subnet register --netuid <NETUID> --wallet validator --wallet-hotkey default
btcli -n test subnet register --netuid <NETUID> --wallet miner     --wallet-hotkey default

# 4. Run a Bittensor v11 authenticated miner (advertises endpoint via ServeAxon)
gatezero miner --network test --netuid <NETUID> --wallet-name miner --wallet-hotkey default \
  --solver hybrid --external-ip <PUBLIC_IP> --port 8091 --serve-axon

# 5. Run the validator (queries metagraph -> signed commit/reveal -> CaDiCaL CEC -> CommitWeights)
gatezero validator --network test --netuid <NETUID> --wallet-name validator --wallet-hotkey default \
  --receipt-out artifacts/testnet_validator_receipt.json

# Optional: validate locally hosted Testnet miners bound to their live on-chain metagraph hotkeys
# without publishing a private server IP via ServeAxon:
gatezero validator --network test --netuid <NETUID> --wallet-name validator --wallet-hotkey default \
  --local-endpoints 1=127.0.0.1:18091,2=127.0.0.1:18092,3=127.0.0.1:18093 \
  --receipt-out artifacts/testnet_validator_receipt.json
```

## Architecture, Mechanism Design & Go-To-Market

- **[docs/MECHANISM_DESIGN.md](docs/MECHANISM_DESIGN.md)** — Formal proofs of $GL(n, \mathbb{F}_2)$ affine-mask invariance, bitset-canonical structural-hash Sybil zeroing, deterministic conflict-budget `vtrust` convergence, sharpened Pareto frontier scoring, and 12-epoch benchmark.
- **[docs/GTM_AND_ROADMAP.md](docs/GTM_AND_ROADMAP.md)** — Target FHE/MPC demand & business model, Bittensor & dTAO economic fit, scaling roadmap toward CP#3 and mainnet, and honest pilot hypotheses.

- `gatezero/circuit.py` — AIGER-style unsigned literal XAG IR, strict topological validation, $O(|V|)$ exact FHE `AND_depth` / `AND_count`, 64-way bit-parallel simulator, canonical structural hashing.
- `gatezero/cec.py` — Tseitin CNF miter + PySAT `Cadical195` conflict-budgeted formal equivalence checker.
- `gatezero/challenges.py` — Deterministic epoch challenge generator across 4 FHE/MPC families (`fhe_comparator_relu`, `gf2_multiplier`, `sbox_nonlinear`, `affine_masked_core`).
- `gatezero/baseline.py` — Deterministic validator baseline optimizer.
- `gatezero/incentive.py` — Solution commit-reveal, baseline domination guard, canonical structural Sybil zeroing, sharpened Pareto weights, and `Overlap_d` weight-copying decay audit.
- `gatezero/solvers.py` — 3 distinct honest solvers (`AlgebraicTreeMiner`: Huffman + prefix-tree; `DistributiveFactorMiner`: GF(2) factoring + Level-1 bilinear Karatsuba; `HybridPortfolioMiner`: affine-cut 4-var Davio resynthesis + Level-2 recursive Karatsuba + prefix-tree portfolio) + adversarial miners for verification.
- `gatezero/network.py` — Bittensor v11 FastAPI miner server (`bittensor.http_auth.verify`, `InMemoryNonceStore`, `ServeAxon`) and signed validator client (`bittensor.http_auth.sign`, `CommitWeights`/`SetWeights`, `--local-endpoints`).
- `gatezero/dashboard.py` — Self-contained HTML/SVG layered XAG depth visualizer & epoch audit report.

## Honest Scope & Limitations

- Target circuits for CP#2 are bounded combinational XAG blocks (`1..128` inputs, `<=4096` gates) sized so CaDiCaL 195 proves full $2^n$ equivalence in milliseconds on a standard CPU VPS. Sequential/stateful RTL circuits and multi-million-gate full-chip netlists are outside scope.
- Testnet NetUID creation requires 1.0 test TAO from the Bittensor Testnet faucet/community channel. The `gatezero demo` and `pytest` suites verify the complete cryptographic auth, commit-reveal, SAT-CEC, and scoring loop locally without requiring faucet funds first.

## Credits

See [THIRD_PARTY.md](THIRD_PARTY.md) for full dependency and public-domain specification notices.
