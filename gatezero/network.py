"""Native Bittensor v11 networking layer for GateZero (FastAPI + bittensor.http_auth + ServeAxon).

Bittensor v11 removed legacy Axon/Dendrite/Synapse RPC wrappers in favor of standard HTTP
services authenticated via `bittensor.http_auth` and advertised on-chain via `ServeAxon`.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import secrets
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Iterable

import aiohttp
import bittensor as bt
from fastapi import FastAPI, HTTPException, Request
from pydantic import ValidationError

from gatezero.challenges import EpochChallenge
from gatezero.circuit import XAGCircuit
from gatezero.incentive import MinerSubmission, compute_solution_commit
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

MAX_BODY_BYTES = 1_048_576  # 1 MiB cap on incoming/outgoing XAG payloads
MAX_RESP_BYTES = 1_048_576
MAX_CACHE_PER_CALLER = 16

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


async def _read_bounded_body(request: Request, max_bytes: int = MAX_BODY_BYTES) -> bytes:
    """Stream-read request body with a hard memory cap before auth or JSON parsing."""
    cl = request.headers.get("content-length")
    if cl is not None:
        try:
            if int(cl) > max_bytes:
                raise HTTPException(status_code=413, detail=f"payload exceeds {max_bytes} bytes")
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(status_code=413, detail=f"payload exceeds {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def create_miner_app(
    miner_hotkey_ss58: str,
    solver: BaseMinerSolver,
    *,
    allowed_validator_hotkeys: set[str] | None = None,
    expected_crypto_type: int = bt.CRYPTO_SR25519,
    max_cache: int = 64,
    max_concurrent_solves: int = 2,
) -> FastAPI:
    """Build a Bittensor v11 authenticated FastAPI application for a GateZero miner."""
    app = FastAPI(title="GateZero Miner (Bittensor v11)", version="0.2.0")
    nonce_store = bt.http_auth.InMemoryNonceStore(retention=120.0)
    # Keyed by (caller_hotkey, challenge_id) so one caller cannot poison or evict another
    cache: OrderedDict[tuple[str, str], _CachedSolution] = OrderedDict()
    solve_sem = asyncio.Semaphore(max(1, max_concurrent_solves))

    async def _verify_request(request: Request, path: str) -> tuple[bytes, bt.http_auth.Caller]:
        body = await _read_bounded_body(request, MAX_BODY_BYTES)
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
        body, caller = await _verify_request(request, "/v1/commit")
        try:
            req = CommitRequest.model_validate_json(body)
        except (ValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=f"invalid commit request: {exc}") from exc
        ch = req.challenge
        ckey = (caller.hotkey_ss58, ch.challenge_id)

        if ckey not in cache:
            async with solve_sem:
                sol_circuit = await asyncio.to_thread(solver.solve, ch.reference_circuit)
            nonce = secrets.token_hex(16)
            commit_hash = compute_solution_commit(
                miner_hotkey_ss58, ch.challenge_id, nonce, sol_circuit
            )
            cache[ckey] = _CachedSolution(
                challenge_id=ch.challenge_id,
                nonce=nonce,
                commit_hash=commit_hash,
                circuit=sol_circuit,
            )
            # Enforce per-caller cap first, then global cap
            caller_keys = [k for k in cache.keys() if k[0] == caller.hotkey_ss58]
            while len(caller_keys) > MAX_CACHE_PER_CALLER:
                cache.pop(caller_keys.pop(0), None)
            while len(cache) > max_cache:
                cache.popitem(last=False)
        else:
            cache.move_to_end(ckey)

        entry = cache[ckey]
        return CommitResponse(
            challenge_id=ch.challenge_id,
            miner_hotkey=miner_hotkey_ss58,
            solver_name=solver.name,
            commit_hash=entry.commit_hash,
        )

    @app.post("/v1/reveal", response_model=RevealResponse)
    async def handle_reveal(request: Request) -> RevealResponse:
        body, caller = await _verify_request(request, "/v1/reveal")
        try:
            req = RevealRequest.model_validate_json(body)
        except (ValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=f"invalid reveal request: {exc}") from exc
        entry = cache.get((caller.hotkey_ss58, req.challenge_id))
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


def _is_safe_public_axon(ip_str: str, port_str: str) -> tuple[bool, str]:
    """Reject loopback, RFC1918, link-local/IMDS, multicast, and out-of-range ports on ServeAxon."""
    if not port_str.isdigit():
        return False, ""
    port = int(port_str)
    if port < 1 or port > 65535:
        return False, ""
    cleaned = ip_str.strip().strip("[]")
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return False, ""
    if not ip_obj.is_global:
        return False, ""
    host = f"[{ip_obj}]" if ip_obj.version == 6 else str(ip_obj)
    return True, f"http://{host}:{port}"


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
            ok, url = _is_safe_public_axon(ip, port_s)
            if ok:
                endpoints.append(MinerEndpoint(uid=n.uid, hotkey=n.hotkey, base_url=url))
    return binfo.number, binfo.hash, endpoints


async def _read_bounded_response(resp: aiohttp.ClientResponse, max_bytes: int = MAX_RESP_BYTES) -> bytes:
    data = await resp.content.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"response body exceeded {max_bytes} bytes")
    return data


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
    commit_errors: dict[int, str] = {}

    async with aiohttp.ClientSession() as session:
        # Phase 1: Concurrent signed commits, timestamped on actual response receipt
        async def _send_commit(
            ep: MinerEndpoint,
        ) -> tuple[MinerEndpoint, int, CommitResponse | None, str | None]:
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
                    allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(total=commit_timeout_s),
                ) as resp:
                    if resp.status != 200:
                        return ep, time.monotonic_ns(), None, f"commit HTTP {resp.status}"
                    raw = await _read_bounded_response(resp)
                    recv_ns = time.monotonic_ns()
                    cres = CommitResponse.model_validate_json(raw)
                    if cres.miner_hotkey != ep.hotkey:
                        return ep, recv_ns, None, "commit miner_hotkey mismatch"
                    if cres.challenge_id != challenge.challenge_id:
                        return ep, recv_ns, None, "commit challenge_id mismatch"
                    return ep, recv_ns, cres, None
            except Exception as exc:
                return ep, time.monotonic_ns(), None, f"commit error: {exc}"

        commit_results = await asyncio.gather(*(_send_commit(m) for m in miner_list))
        landed: list[tuple[int, str, MinerEndpoint, CommitResponse]] = []
        for ep, recv_ns, cres, err in commit_results:
            if cres is not None:
                tb = hashlib.blake2b(
                    f"{challenge.seed_hex}|{ep.hotkey}".encode("utf-8"), digest_size=8
                ).hexdigest()
                landed.append((recv_ns, tb, ep, cres))
            elif err:
                commit_errors[ep.uid] = err

        # Assign commit_order strictly by actual receipt time (seeded hash tie-break)
        landed.sort(key=lambda item: (item[0], item[1]))
        for order_idx, (_ns, _tb, ep, cres) in enumerate(landed, start=1):
            commits[ep.uid] = (order_idx, cres)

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
                    schema_error=commit_errors.get(ep.uid, "no valid commit received in phase 1"),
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
                    allow_redirects=False,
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
                    raw = await _read_bounded_response(resp)
                    rres = RevealResponse.model_validate_json(raw)
                    if rres.challenge_id != challenge.challenge_id or rres.miner_hotkey != ep.hotkey:
                        return MinerSubmission(
                            uid=ep.uid,
                            hotkey=ep.hotkey,
                            solver_name=cres.solver_name,
                            commit_hash=cres.commit_hash,
                            commit_order=order,
                            nonce="",
                            circuit=None,
                            schema_error="reveal challenge_id or miner_hotkey mismatch",
                        )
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
