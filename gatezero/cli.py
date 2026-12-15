"""GateZero CLI: one-command verified demo, Bittensor v11 miner/validator nodes, and testnet probe."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

import bittensor as bt
import uvicorn
from rich.console import Console
from rich.table import Table

from gatezero.challenges import ALL_FAMILIES, generate_epoch_challenge
from gatezero.circuit import evaluate_metrics
from gatezero.dashboard import generate_html_report
from gatezero.incentive import (
    EpochReport,
    MinerSubmission,
    compute_overlap_decay,
    compute_solution_commit,
    score_epoch,
)
from gatezero.network import (
    SOLVER_REGISTRY,
    advertise_miner_axon,
    create_miner_app,
    discover_miner_endpoints,
    parse_local_endpoints,
    query_miners_commit_reveal,
    submit_weights_onchain,
)
from gatezero.solvers import (
    AlgebraicTreeMiner,
    DistributiveFactorMiner,
    HybridPortfolioMiner,
    NonEquivCheaterMiner,
    obfuscate_as_sybil_clone,
)

console = Console()


def cmd_demo(args: argparse.Namespace) -> int:
    """Run a self-contained multi-epoch verified simulation + generate HTML/SVG dashboard."""
    epochs = args.epochs
    reports: list[EpochReport] = []
    weight_history: list[dict[int, float]] = []

    honest_solvers = [
        (0, "5HonestAlgTree0000000000000000000000000000000001", AlgebraicTreeMiner()),
        (1, "5HonestDistrib0000000000000000000000000000000002", DistributiveFactorMiner()),
        (2, "5HonestHybrid00000000000000000000000000000000003", HybridPortfolioMiner()),
    ]
    cheater = NonEquivCheaterMiner()

    console.rule("[bold green]GateZero — FHE Multiplicative-Depth Subnet Verified Demo[/bold green]")
    console.print(
        "Validator: [bold]PySAT CaDiCaL 195[/bold] (deterministic conflict budget, zero wall-clock nondeterminism)\n"
        "Miners: 3 honest diverse solvers + 1 obfuscated Sybil cloner + 1 non-equivalent cheater + 1 lazy baseline copier\n"
    )

    for e in range(epochs):
        block_hash = f"0x{e:08x}a7c4b9e1f0039d22"
        ch = generate_epoch_challenge(netuid=args.netuid, epoch=e, block_hash=block_hash)

        subs: list[MinerSubmission] = []
        best_honest_circ = ch.baseline_circuit
        for order_idx, (uid, hk, solver) in enumerate(honest_solvers, start=1):
            sol = solver.solve(ch.reference_circuit)
            if uid == 2:
                best_honest_circ = sol
            nonce = f"ep{e}-u{uid}"
            subs.append(
                MinerSubmission(
                    uid=uid,
                    hotkey=hk,
                    solver_name=solver.name,
                    commit_hash=compute_solution_commit(hk, ch.challenge_id, nonce, sol),
                    commit_order=order_idx,
                    nonce=nonce,
                    circuit=sol,
                )
            )

        # Adversarial uid=3: Sybil cloner obfuscating uid=2's winning circuit
        sybil_hk = "5AdversarySybil000000000000000000000000000000004"
        sybil_circ = obfuscate_as_sybil_clone(best_honest_circ, seed=100 + e)
        subs.append(
            MinerSubmission(
                uid=3,
                hotkey=sybil_hk,
                solver_name="adversarial_sybil_clone",
                commit_hash=compute_solution_commit(sybil_hk, ch.challenge_id, f"syb-{e}", sybil_circ),
                commit_order=4,
                nonce=f"syb-{e}",
                circuit=sybil_circ,
            )
        )

        # Adversarial uid=4: Non-equivalent depth-0 cheater
        cheat_hk = "5AdversaryCheat000000000000000000000000000000005"
        cheat_circ = cheater.solve(ch.reference_circuit)
        subs.append(
            MinerSubmission(
                uid=4,
                hotkey=cheat_hk,
                solver_name=cheater.name,
                commit_hash=compute_solution_commit(cheat_hk, ch.challenge_id, f"cht-{e}", cheat_circ),
                commit_order=5,
                nonce=f"cht-{e}",
                circuit=cheat_circ,
            )
        )

        # Lazy uid=5: submits validator baseline unmodified
        lazy_hk = "5LazyBaseline00000000000000000000000000000000006"
        subs.append(
            MinerSubmission(
                uid=5,
                hotkey=lazy_hk,
                solver_name="lazy_baseline_copy",
                commit_hash=compute_solution_commit(lazy_hk, ch.challenge_id, f"lzy-{e}", ch.baseline_circuit),
                commit_order=6,
                nonce=f"lzy-{e}",
                circuit=ch.baseline_circuit,
            )
        )

        rep = score_epoch(ch, subs)
        reports.append(rep)
        weight_history.append(rep.weights_by_uid)

        bm = ch.baseline_metrics
        table = Table(
            title=f"Epoch {e} | {ch.family} | Baseline: AND_depth={bm.and_depth}, AND_gates={bm.and_count}",
            show_lines=False,
        )
        table.add_column("UID", style="cyan")
        table.add_column("Miner")
        table.add_column("Verdict")
        table.add_column("Depth -> AND", justify="right")
        table.add_column("SAT-CEC (ms)", justify="right")
        table.add_column("Weight", justify="right", style="bold")

        for ev in rep.evaluations:
            color = "green" if ev.status == "OK" else "red"
            m_str = f"{ev.metrics.and_depth} / {ev.metrics.and_count}" if ev.metrics else "-"
            cec_str = f"{ev.cec.status} ({ev.cec.elapsed_ms:.1f})" if ev.cec else "pre-filtered"
            table.add_row(
                str(ev.uid),
                ev.solver_name,
                f"[{color}]{ev.status}[/{color}]",
                m_str,
                cec_str,
                f"{ev.normalized_weight:.3f}",
            )
        console.print(table)

    decay = compute_overlap_decay(weight_history, max_lag=min(4, max(1, epochs - 1)))
    console.print("\n[bold]Anti-Weight-Copying Overlap_d Audit:[/bold]", decay)

    if args.html:
        out_path = generate_html_report(reports, decay, Path(args.html))
        console.print(f"[green]HTML/SVG dashboard written to:[/green] {out_path.resolve()}")

    if args.json_out:
        summary = {
            "epochs": len(reports),
            "overlap_decay": decay,
            "results": [
                {
                    "challenge_id": r.challenge.challenge_id,
                    "family": r.challenge.family,
                    "baseline": r.challenge.baseline_metrics.as_dict(),
                    "weights": r.weights_by_uid,
                    "verdicts": {e.uid: e.status for e in r.evaluations},
                }
                for r in reports
            ],
        }
        Path(args.json_out).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return 0


def cmd_miner(args: argparse.Namespace) -> int:
    """Start a live Bittensor v11 authenticated GateZero miner HTTP server."""
    wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey, path=args.wallet_path)
    hotkey_ss58 = wallet.hotkey.ss58_address
    solver_cls = SOLVER_REGISTRY[args.solver]
    solver = solver_cls()

    if args.serve_axon:
        sub = bt.Subtensor(network=args.network)
        res = advertise_miner_axon(sub, wallet, args.netuid, args.external_ip, args.port)
        console.print(f"[bold]ServeAxon result:[/bold] {res}")

    allowed = set(args.allow_validator) if args.allow_validator else None
    app = create_miner_app(hotkey_ss58, solver, allowed_validator_hotkeys=allowed)
    console.print(
        f"[green]GateZero Miner starting[/green] hotkey={hotkey_ss58} solver={solver.name} bind={args.host}:{args.port}"
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def cmd_validator(args: argparse.Namespace) -> int:
    """Run one or more live Bittensor v11 validator epochs (commit -> reveal -> CEC -> set weights)."""
    wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey, path=args.wallet_path)
    sub = bt.Subtensor(network=args.network)
    local_eps = parse_local_endpoints(args.local_endpoints) if args.local_endpoints else None
    round_receipts: list[dict] = []

    async def _run_once(epoch_idx: int) -> EpochReport:
        block, block_hash, miners = discover_miner_endpoints(
            sub,
            args.netuid,
            exclude_hotkey=wallet.hotkey.ss58_address,
            local_endpoints=local_eps,
        )
        epoch = block // max(1, args.epoch_blocks)
        ch = generate_epoch_challenge(netuid=args.netuid, epoch=epoch + epoch_idx, block_hash=block_hash)
        bm = ch.baseline_metrics
        console.print(
            f"[cyan]Block {block}[/cyan] | Challenge {ch.challenge_id} ({ch.family}) | "
            f"Baseline depth={bm.and_depth} and={bm.and_count} | Active miners: {len(miners)}"
        )
        subs = await query_miners_commit_reveal(wallet, ch, miners)
        rep = score_epoch(ch, subs)

        table = Table(title=f"Live Validator Round {epoch_idx} | NetUID {args.netuid} | {ch.family}")
        table.add_column("UID", style="cyan")
        table.add_column("Solver")
        table.add_column("Verdict")
        table.add_column("Depth / AND", justify="right")
        table.add_column("Weight", justify="right", style="bold")
        for ev in rep.evaluations:
            m_str = f"{ev.metrics.and_depth} / {ev.metrics.and_count}" if ev.metrics else "-"
            table.add_row(str(ev.uid), ev.solver_name, ev.status, m_str, f"{ev.normalized_weight:.4f}")
        console.print(table)

        w_res = None
        w_err: str | None = None
        if not args.dry_run and any(w > 0 for w in rep.weights_by_uid.values()):
            try:
                w_res = submit_weights_onchain(
                    sub,
                    wallet,
                    args.netuid,
                    rep.weights_by_uid,
                    use_commit_reveal=not args.no_commit_reveal,
                )
                console.print(f"[bold green]On-chain weights result:[/bold green] {w_res}")
            except Exception as exc:
                w_err = f"{type(exc).__name__}: {exc}"
                console.print(f"[bold red]On-chain weights failed (logged to receipt):[/bold red] {w_err}")
        else:
            console.print(f"[yellow]Dry-run / zero weights:[/yellow] {rep.weights_by_uid}")

        round_receipts.append(
            {
                "network": args.network,
                "netuid": args.netuid,
                "block": block,
                "block_hash": block_hash,
                "challenge_id": ch.challenge_id,
                "family": ch.family,
                "baseline": bm.as_dict(),
                "weights_by_uid": rep.weights_by_uid,
                "evaluations": [
                    {
                        "uid": ev.uid,
                        "hotkey": ev.hotkey,
                        "solver": ev.solver_name,
                        "status": ev.status,
                        "metrics": ev.metrics.as_dict() if ev.metrics else None,
                        "cec_status": ev.cec.status if ev.cec else None,
                        "cec_ms": round(ev.cec.elapsed_ms, 2) if ev.cec else None,
                        "weight": round(ev.normalized_weight, 6),
                    }
                    for ev in rep.evaluations
                ],
                "onchain_weights": (
                    {
                        "success": bool(w_res.success),
                        "extrinsic_id": w_res.extrinsic_id,
                        "block_hash": w_res.block_hash,
                        "explorer_url": w_res.explorer_url,
                        "message": w_res.message,
                    }
                    if w_res is not None
                    else ({"success": False, "error": w_err} if w_err else None)
                ),
            }
        )
        return rep

    for i in range(args.rounds):
        asyncio.run(_run_once(i))

    if args.receipt_out:
        out_p = Path(args.receipt_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(round_receipts, indent=2), encoding="utf-8")
        console.print(f"[green]Validator receipt written to:[/green] {out_p.resolve()}")
    return 0


def cmd_testnet_status(args: argparse.Namespace) -> int:
    """Read-only probe of Bittensor Testnet block, subnet create cost, and optional NetUID metagraph."""
    sub = bt.Subtensor(network=args.network)
    binfo = sub.block_info()
    console.print(f"Network: [bold]{args.network}[/bold] | Block: [cyan]{binfo.number}[/cyan] | Hash: {binfo.hash}")
    if args.netuid is not None:
        mg = sub.subnets.metagraph(args.netuid)
        axons = sum(1 for n in mg.neurons if n.axon)
        console.print(
            f"NetUID {args.netuid}: name={mg.name!r} uids={mg.num_uids}/{mg.max_uids} tempo={mg.tempo} active_axons={axons}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="gatezero", description="GateZero Bittensor v11 FHE Circuit Synthesis Subnet")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_demo = sub.add_parser("demo", help="Run deterministic multi-epoch verified demo with adversarial miners")
    p_demo.add_argument("--epochs", type=int, default=8)
    p_demo.add_argument("--netuid", type=int, default=1)
    p_demo.add_argument("--html", type=str, default="artifacts/gatezero_dashboard.html")
    p_demo.add_argument("--json-out", type=str, default="")
    p_demo.set_defaults(func=cmd_demo)

    p_min = sub.add_parser("miner", help="Run Bittensor v11 authenticated HTTP miner")
    p_min.add_argument("--wallet-name", default="miner")
    p_min.add_argument("--wallet-hotkey", default="default")
    p_min.add_argument("--wallet-path", default="~/.bittensor/wallets")
    p_min.add_argument("--solver", choices=list(SOLVER_REGISTRY.keys()), default="hybrid")
    p_min.add_argument("--host", default="0.0.0.0")
    p_min.add_argument("--port", type=int, default=8091)
    p_min.add_argument("--network", default="test")
    p_min.add_argument("--netuid", type=int, default=1)
    p_min.add_argument("--external-ip", default="127.0.0.1")
    p_min.add_argument("--serve-axon", action="store_true")
    p_min.add_argument("--allow-validator", action="append", default=[])
    p_min.set_defaults(func=cmd_miner)

    p_val = sub.add_parser("validator", help="Run Bittensor v11 validator commit->reveal->CEC->weights loop")
    p_val.add_argument("--wallet-name", default="validator")
    p_val.add_argument("--wallet-hotkey", default="default")
    p_val.add_argument("--wallet-path", default="~/.bittensor/wallets")
    p_val.add_argument("--network", default="test")
    p_val.add_argument("--netuid", type=int, required=True)
    p_val.add_argument("--epoch-blocks", type=int, default=100)
    p_val.add_argument("--rounds", type=int, default=1)
    p_val.add_argument("--dry-run", action="store_true")
    p_val.add_argument("--no-commit-reveal", action="store_true")
    p_val.add_argument(
        "--local-endpoints",
        default="",
        help="Optional uid=host:port CSV overrides bound to live on-chain metagraph hotkeys (e.g. 1=127.0.0.1:18091,2=127.0.0.1:18092)",
    )
    p_val.add_argument("--receipt-out", default="", help="Write structured JSON receipt of live validator rounds")
    p_val.set_defaults(func=cmd_validator)

    p_st = sub.add_parser("testnet-status", help="Read-only Bittensor Testnet status probe")
    p_st.add_argument("--network", default="test")
    p_st.add_argument("--netuid", type=int, default=None)
    p_st.set_defaults(func=cmd_testnet_status)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
