"""HTTP protocol schemas for GateZero Bittensor v11 Miner <-> Validator communication."""

from __future__ import annotations

from pydantic import BaseModel, Field

from gatezero.circuit import XAGCircuit


class ChallengePayload(BaseModel):
    challenge_id: str = Field(min_length=1, max_length=128)
    epoch: int = Field(ge=0)
    netuid: int = Field(ge=0)
    family: str = Field(min_length=1, max_length=64)
    seed_hex: str = Field(min_length=1, max_length=128)
    baseline_and_depth: int = Field(ge=0)
    baseline_and_count: int = Field(ge=0)
    reference_circuit: XAGCircuit


class CommitRequest(BaseModel):
    challenge: ChallengePayload


class CommitResponse(BaseModel):
    challenge_id: str = Field(min_length=1, max_length=128)
    miner_hotkey: str = Field(min_length=1, max_length=128)
    solver_name: str = Field(min_length=1, max_length=64)
    commit_hash: str = Field(min_length=1, max_length=128)


class RevealRequest(BaseModel):
    challenge_id: str = Field(min_length=1, max_length=128)


class RevealResponse(BaseModel):
    challenge_id: str = Field(min_length=1, max_length=128)
    miner_hotkey: str = Field(min_length=1, max_length=128)
    solver_name: str = Field(min_length=1, max_length=64)
    nonce: str = Field(min_length=1, max_length=128)
    circuit: XAGCircuit


class HealthResponse(BaseModel):
    status: str = "ok"
    subnet: str = "gatezero"
    version: str = "0.2.0"
    miner_hotkey: str = Field(min_length=1, max_length=128)
    solver_name: str = Field(min_length=1, max_length=64)
    cached_challenges: int = Field(ge=0)
