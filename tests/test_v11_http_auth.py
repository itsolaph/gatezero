"""End-to-end Bittensor v11 HTTP authentication & Commit->Reveal protocol tests."""

from __future__ import annotations

import tempfile

import bittensor as bt
from fastapi.testclient import TestClient

from gatezero.cec import check_equivalence
from gatezero.challenges import generate_epoch_challenge
from gatezero.incentive import MinerSubmission, compute_solution_commit, score_epoch
from gatezero.network import create_miner_app, parse_local_endpoints
from gatezero.protocol import ChallengePayload, CommitRequest, CommitResponse, RevealRequest, RevealResponse
from gatezero.solvers import HybridPortfolioMiner


def _make_wallet(tmpdir: str, name: str) -> bt.Wallet:
    w = bt.Wallet(name=name, hotkey="default", path=tmpdir)
    w.create_new_coldkey(overwrite=True, use_password=False)
    w.create_new_hotkey(overwrite=True, use_password=False)
    return w


def test_v11_http_auth_commit_reveal_and_replay_protection():
    with tempfile.TemporaryDirectory() as td:
        w_val = _make_wallet(td, "val")
        w_min = _make_wallet(td, "min")
        w_rogue = _make_wallet(td, "rogue")

        app = create_miner_app(
            w_min.hotkey.ss58_address,
            HybridPortfolioMiner(),
            allowed_validator_hotkeys={w_val.hotkey.ss58_address},
        )
        client = TestClient(app)

        # 1. Health check works without auth
        r_health = client.get("/health")
        assert r_health.status_code == 200
        assert r_health.json()["miner_hotkey"] == w_min.hotkey.ss58_address

        # Build challenge
        ch = generate_epoch_challenge(netuid=1, epoch=0, block_hash="0xbeef", family="fhe_comparator_relu")
        payload = ChallengePayload(
            challenge_id=ch.challenge_id,
            epoch=ch.epoch,
            netuid=ch.netuid,
            family=ch.family,
            seed_hex=ch.seed_hex,
            baseline_and_depth=ch.baseline_metrics.and_depth,
            baseline_and_count=ch.baseline_metrics.and_count,
            reference_circuit=ch.reference_circuit,
        )
        commit_body = CommitRequest(challenge=payload).model_dump_json().encode("utf-8")

        # 2. Unsigned request MUST be rejected 401
        r_unauth = client.post("/v1/commit", content=commit_body, headers={"Content-Type": "application/json"})
        assert r_unauth.status_code == 401

        # 3. Rogue validator validly signed MUST be rejected 403
        rogue_hdrs = bt.http_auth.sign(
            w_rogue, method="POST", path="/v1/commit", body=commit_body, receiver_ss58=w_min.hotkey.ss58_address
        )
        rogue_hdrs["Content-Type"] = "application/json"
        r_rogue = client.post("/v1/commit", content=commit_body, headers=rogue_hdrs)
        assert r_rogue.status_code == 403

        # 4. Wrong receiver MUST be rejected 401
        wrong_recv_hdrs = bt.http_auth.sign(
            w_val, method="POST", path="/v1/commit", body=commit_body, receiver_ss58=w_rogue.hotkey.ss58_address
        )
        wrong_recv_hdrs["Content-Type"] = "application/json"
        r_wrong = client.post("/v1/commit", content=commit_body, headers=wrong_recv_hdrs)
        assert r_wrong.status_code == 401

        # 5. Valid signed commit succeeds
        val_hdrs = bt.http_auth.sign(
            w_val, method="POST", path="/v1/commit", body=commit_body, receiver_ss58=w_min.hotkey.ss58_address
        )
        val_hdrs["Content-Type"] = "application/json"
        r_commit = client.post("/v1/commit", content=commit_body, headers=val_hdrs)
        assert r_commit.status_code == 200
        cres = CommitResponse.model_validate_json(r_commit.text)
        assert cres.miner_hotkey == w_min.hotkey.ss58_address

        # 6. Exact replay of the same signed headers MUST be rejected 401 by InMemoryNonceStore!
        r_replay = client.post("/v1/commit", content=commit_body, headers=val_hdrs)
        assert r_replay.status_code == 401

        # 7. Valid signed reveal returns formally equivalent, baseline-beating circuit matching commit_hash
        reveal_body = RevealRequest(challenge_id=ch.challenge_id).model_dump_json().encode("utf-8")
        rev_hdrs = bt.http_auth.sign(
            w_val, method="POST", path="/v1/reveal", body=reveal_body, receiver_ss58=w_min.hotkey.ss58_address
        )
        rev_hdrs["Content-Type"] = "application/json"
        r_rev = client.post("/v1/reveal", content=reveal_body, headers=rev_hdrs)
        assert r_rev.status_code == 200
        rres = RevealResponse.model_validate_json(r_rev.text)

        assert compute_solution_commit(w_min.hotkey.ss58_address, ch.challenge_id, rres.nonce, rres.circuit) == cres.commit_hash
        assert check_equivalence(ch.reference_circuit, rres.circuit).is_equivalent

        rep = score_epoch(
            ch,
            [
                MinerSubmission(
                    uid=0,
                    hotkey=w_min.hotkey.ss58_address,
                    solver_name=rres.solver_name,
                    commit_hash=cres.commit_hash,
                    commit_order=1,
                    nonce=rres.nonce,
                    circuit=rres.circuit,
                )
            ],
        )
        assert rep.evaluations[0].status == "OK"
        assert rep.weights_by_uid[0] == 1.0


def test_parse_local_endpoints():
    parsed = parse_local_endpoints("1=127.0.0.1:18091, 2=http://127.0.0.1:18092/")
    assert parsed == {1: "http://127.0.0.1:18091", 2: "http://127.0.0.1:18092"}
    assert parse_local_endpoints("") == {}
