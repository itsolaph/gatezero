"""HTTP protocol schemas for GateZero Bittensor v11 Miner <-> Validator communication."""

from __future__ import annotations

from pydantic import BaseModel, Field

from gatezero.circuit import XAGCircuit


class ChallengePayload(BaseModel):
    challenge_id: str
    epoch: int
    netuid: int
    family: str
    seed_hex: str
    baseline_and_depth: int
    baseline_and_count: int
    reference_circuit: XAGCircuit


class CommitRequest(BaseModel):
    challenge: ChallengePayload


class CommitResponse(BaseModel):
    challenge_id: str
    miner_hotkey: str
    solver_name: str
    commit_hash: str


class RevealRequest(BaseModel):
    challenge_id: str


class RevealResponse(BaseModel):
    challenge_id: str
    miner_hotkey: str
    solver_name: str
    nonce: str
    circuit: XAGCircuit


class HealthResponse(BaseModel):
    status: str = "ok"
    subnet: str = "gatezero"
    version: str = "0.2.0"
    miner_hotkey: str
    solver_name: str
    cached_challenges: int = Field(ge=0)
