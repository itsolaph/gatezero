"""Native Bittensor v11 networking layer for GateZero (FastAPI + bittensor.http_auth + ServeAxon).

Bittensor v11 removed legacy Axon/Dendrite/Synapse RPC wrappers in favor of standard HTTP
services authenticated via `bittensor.http_auth` and advertised on-chain via `ServeAxon`.
"""

from __future__ import annotations

import asyncio
import json
import secrets
from dataclasses import dataclass
from typing import Iterable

import aiohttp
import bittensor as bt
from fastapi import FastAPI, HTTPException, Request

from gatezero.challenges import EpochChallenge, generate_epoch_challenge
from gatezero.circuit import XAGCircuit
from gatezero.incentive import EpochReport, MinerSubmission, compute_solution_commit, score_epoch
from gatezero.protocol import (
    ChallengePayload,
    CommitRequest,
    CommitResponse,
    HealthResponse,
    RevealRequest,
    RevealResponse,
)
from gatezero.solvers import (
    AlgebraicTreeMiner,
    BaseMinerSolver,
    DistributiveFactorMiner,
    HybridPortfolioMiner,
    NonEquivCheaterMiner,
)

SOLVER_REGISTRY: dict[str, type[BaseMinerSolver]] = {
    "hybrid": HybridPortfolioMiner,
    "algebraic": AlgebraicTreeMiner,
    "distributive": DistributiveFactorMiner,
    "cheater": NonEquivCheaterMiner,
}


@dataclass
class _CachedSolution:
    challenge_id: str
    nonce: str
    commit_hash: str
    circuit: XAGCircuit


def create_miner_app(
    miner_hotkey_ss58: str,
    solver: BaseMinerSolver,
    *,
    allowed_validator_hotkeys: set[str] | None = None,
    expected_crypto_type: int = bt.CRYPTO_SR25519,
    max_cache: int = 64,
) -> FastAPI:
    """Build a Bittensor v11 authenticated FastAPI application for a GateZero miner."""
    app = FastAPI(title="GateZero Miner (Bittensor v11)", version="0.1.0")
    nonce_store = bt.http_auth.InMemoryNonceStore(retention=120.0)
    cache: dict[str, _CachedSolution] = {}
    cache_order: list[str] = []

    async def _verify_request(request: Request, path: str) -> tuple[bytes, bt.http_auth.Caller]:
        body = await request.body()
        try:
            caller = bt.http_auth.verify(
                request.headers,
                body,
                method=request.method,
                path=path,
                self_hotkey_ss58=miner_hotkey_ss58,
                expected_crypto_type=expected_crypto_type,
                require_receiver=True,
                nonce_store=nonce_store,
            )
        except bt.http_auth.AuthError as exc:
            raise HTTPException(status_code=401, detail=f"bittensor.http_auth rejected: {exc}") from exc

        if allowed_validator_hotkeys is not None and caller.hotkey_ss58 not in allowed_validator_hotkeys:
            raise HTTPException(
                status_code=403,
                detail=f"hotkey {caller.hotkey_ss58} is not an authorized validator",
            )
        return body, caller

    @app.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        return HealthResponse(
            miner_hotkey=miner_hotkey_ss58,
            solver_name=solver.name,
            cached_challenges=len(cache),
        )

    @app.post("/v1/commit", response_model=CommitResponse)
    async def handle_commit(request: Request) -> CommitResponse:
        body, _caller = await _verify_request(request, "/v1/commit")
        req = CommitRequest.model_validate_json(body)
        ch = req.challenge

        # Solve synchronously (or reuse if validator retries same challenge_id)
        if ch.challenge_id not in cache:
            sol_circuit = solver.solve(ch.reference_circuit)
            nonce = secrets.token_hex(16)
            commit_hash = compute_solution_commit(
                miner_hotkey_ss58, ch.challenge_id, nonce, sol_circuit
            )
            cache[ch.challenge_id] = _CachedSolution(
                challenge_id=ch.challenge_id,
                nonce=nonce,
                commit_hash=commit_hash,
                circuit=sol_circuit,
            )
            cache_order.append(ch.challenge_id)
            while len(cache_order) > max_cache:
                evict = cache_order.pop(0)
                cache.pop(evict, None)

        entry = cache[ch.challenge_id]
        return CommitResponse(
            challenge_id=ch.challenge_id,
            miner_hotkey=miner_hotkey_ss58,
            solver_name=solver.name,
            commit_hash=entry.commit_hash,
        )

    @app.post("/v1/reveal", response_model=RevealResponse)
    async def handle_reveal(request: Request) -> RevealResponse:
        body, _caller = await _verify_request(request, "/v1/reveal")
        req = RevealRequest.model_validate_json(body)
        entry = cache.get(req.challenge_id)
        if entry is None:
            raise HTTPException(status_code=404, detail=f"unknown challenge_id {req.challenge_id}")
        return RevealResponse(
            challenge_id=entry.challenge_id,
            miner_hotkey=miner_hotkey_ss58,
            solver_name=solver.name,
            nonce=entry.nonce,
            circuit=entry.circuit,
        )

    return app


def advertise_miner_axon(
    subtensor: bt.Subtensor,
    wallet: bt.Wallet,
    netuid: int,
    external_ip: str,
    port: int,
) -> bt.ExtrinsicResult:
    """Publish miner HTTP endpoint on-chain using Bittensor v11 ServeAxon intent."""
    intent = bt.ServeAxon(netuid=netuid, ip=external_ip, port=port, protocol=4, version=1)
    return subtensor.execute(intent, wallet)


@dataclass(frozen=True)
class MinerEndpoint:
    uid: int
    hotkey: str
    base_url: str


def parse_local_endpoints(spec: str) -> dict[int, str]:
    """Parse '1=127.0.0.1:18091,2=http://127.0.0.1:18092' into {uid: base_url}.

    Allows running real on-chain Testnet validators against locally hosted Bittensor-v11-signed
    miners (matching their live on-chain metagraph UIDs and hotkeys) without advertising a host IP
    via ServeAxon.
    """
    out: dict[int, str] = {}
    if not spec.strip():
        return out
    for raw_item in spec.split(","):
        item = raw_item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"invalid local endpoint mapping {item!r}; expected uid=host:port")
        uid_s, addr = item.split("=", 1)
        uid = int(uid_s.strip())
        addr = addr.strip().rstrip("/")
        if not addr.startswith(("http://", "https://")):
            addr = f"http://{addr}"
        out[uid] = addr
    return out


def discover_miner_endpoints(
    subtensor: bt.Subtensor,
    netuid: int,
    exclude_hotkey: str | None = None,
    local_endpoints: dict[int, str] | None = None,
) -> tuple[int, str, list[MinerEndpoint]]:
    """Read live Metagraph on Subtensor and return (block, block_hash, active miner HTTP URLs)."""
    mg = subtensor.subnets.metagraph(netuid)
    binfo = subtensor.block_info()
    overrides = local_endpoints or {}
    endpoints: list[MinerEndpoint] = []
    for n in mg.neurons:
        if exclude_hotkey and n.hotkey == exclude_hotkey:
            continue
        if n.uid in overrides:
            endpoints.append(MinerEndpoint(uid=n.uid, hotkey=n.hotkey, base_url=overrides[n.uid]))
            continue
        if n.axon and ":" in n.axon:
            ip, port_s = n.axon.rsplit(":", 1)
            if ip not in ("0.0.0.0", "") and port_s.isdigit() and int(port_s) > 0:
                endpoints.append(MinerEndpoint(uid=n.uid, hotkey=n.hotkey, base_url=f"http://{ip}:{port_s}"))
    return binfo.number, binfo.hash, endpoints


async def query_miners_commit_reveal(
    validator_wallet: bt.Wallet,
    challenge: EpochChallenge,
    miners: Iterable[MinerEndpoint],
    *,
    commit_timeout_s: float = 20.0,
    reveal_timeout_s: float = 10.0,
) -> list[MinerSubmission]:
    """Execute a live two-phase signed HTTP commit -> reveal round against Bittensor v11 miners."""
    payload = ChallengePayload(
        challenge_id=challenge.challenge_id,
        epoch=challenge.epoch,
        netuid=challenge.netuid,
        family=challenge.family,
        seed_hex=challenge.seed_hex,
        baseline_and_depth=challenge.baseline_metrics.and_depth,
        baseline_and_count=challenge.baseline_metrics.and_count,
        reference_circuit=challenge.reference_circuit,
    )
    commit_body = CommitRequest(challenge=payload).model_dump_json().encode("utf-8")
    reveal_body = RevealRequest(challenge_id=challenge.challenge_id).model_dump_json().encode("utf-8")

    miner_list = list(miners)
    commits: dict[int, tuple[int, CommitResponse]] = {}
    commit_seq = 0

    async with aiohttp.ClientSession() as session:
        # Phase 1: Concurrent signed commits
        async def _send_commit(ep: MinerEndpoint) -> tuple[MinerEndpoint, CommitResponse | None, str | None]:
            hdrs = bt.http_auth.sign(
                validator_wallet,
                method="POST",
                path="/v1/commit",
                body=commit_body,
                receiver_ss58=ep.hotkey,
            )
            hdrs["Content-Type"] = "application/json"
            try:
                async with session.post(
                    f"{ep.base_url}/v1/commit",
                    data=commit_body,
                    headers=hdrs,
                    timeout=aiohttp.ClientTimeout(total=commit_timeout_s),
                ) as resp:
                    if resp.status != 200:
                        return ep, None, f"commit HTTP {resp.status}"
                    data = await resp.text()
                    return ep, CommitResponse.model_validate_json(data), None
            except Exception as exc:
                return ep, None, f"commit error: {exc}"

        commit_results = await asyncio.gather(*(_send_commit(m) for m in miner_list))
        for ep, cres, _err in commit_results:
            if cres is not None and cres.miner_hotkey == ep.hotkey:
                commit_seq += 1
                commits[ep.uid] = (commit_seq, cres)

        # Phase 2: Reveal only from miners that landed a valid commit in Phase 1
        async def _send_reveal(ep: MinerEndpoint) -> MinerSubmission:
            if ep.uid not in commits:
                return MinerSubmission(
                    uid=ep.uid,
                    hotkey=ep.hotkey,
                    solver_name="unreachable",
                    commit_hash="",
                    commit_order=999_999,
                    nonce="",
                    circuit=None,
                    schema_error="no valid commit received in phase 1",
                )
            order, cres = commits[ep.uid]
            hdrs = bt.http_auth.sign(
                validator_wallet,
                method="POST",
                path="/v1/reveal",
                body=reveal_body,
                receiver_ss58=ep.hotkey,
            )
            hdrs["Content-Type"] = "application/json"
            try:
                async with session.post(
                    f"{ep.base_url}/v1/reveal",
                    data=reveal_body,
                    headers=hdrs,
                    timeout=aiohttp.ClientTimeout(total=reveal_timeout_s),
                ) as resp:
                    if resp.status != 200:
                        return MinerSubmission(
                            uid=ep.uid,
                            hotkey=ep.hotkey,
                            solver_name=cres.solver_name,
                            commit_hash=cres.commit_hash,
                            commit_order=order,
                            nonce="",
                            circuit=None,
                            schema_error=f"reveal HTTP {resp.status}",
                        )
                    raw = await resp.text()
                    rres = RevealResponse.model_validate_json(raw)
                    return MinerSubmission(
                        uid=ep.uid,
                        hotkey=ep.hotkey,
                        solver_name=rres.solver_name,
                        commit_hash=cres.commit_hash,
                        commit_order=order,
                        nonce=rres.nonce,
                        circuit=rres.circuit,
                    )
            except Exception as exc:
                return MinerSubmission(
                    uid=ep.uid,
                    hotkey=ep.hotkey,
                    solver_name=cres.solver_name,
                    commit_hash=cres.commit_hash,
                    commit_order=order,
                    nonce="",
                    circuit=None,
                    schema_error=f"reveal parse/network error: {exc}",
                )

        submissions = await asyncio.gather(*(_send_reveal(m) for m in miner_list))
    return list(submissions)


def submit_weights_onchain(
    subtensor: bt.Subtensor,
    wallet: bt.Wallet,
    netuid: int,
    weights_by_uid: dict[int, float],
    *,
    use_commit_reveal: bool = True,
    version_key: int = 1,
) -> bt.ExtrinsicResult | None:
    """Submit normalized weights to Subtensor using Bittensor v11 CommitWeights or SetWeights."""
    positive = [(uid, w) for uid, w in sorted(weights_by_uid.items()) if w > 0.0]
    if not positive:
        return None
    uids = [u for u, _ in positive]
    weights = [w for _, w in positive]
    intent = (
        bt.CommitWeights(netuid=netuid, uids=uids, weights=weights, version_key=version_key)
        if use_commit_reveal
        else bt.SetWeights(netuid=netuid, uids=uids, weights=weights, version_key=version_key)
    )
    return subtensor.execute(intent, wallet)
