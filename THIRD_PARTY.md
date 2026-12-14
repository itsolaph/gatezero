# Third-Party Notices

GateZero uses the following open-source libraries and public-domain cryptographic specifications:

| Package / Source | Version / Ref | License | Usage |
| --- | --- | --- | --- |
| [bittensor](https://github.com/opentensor/bittensor) | `>=11.0.0` (tested `11.3.11`) | MIT | Bittensor v11 Subtensor client, intents (`ServeAxon`, `CommitWeights`, `SetWeights`), `bittensor.http_auth`, and wallet primitives |
| [python-sat (PySAT)](https://github.com/pysathq/pysat) | `>=1.8.dev13` (tested `1.9.dev27`) | MIT | Python bindings to the CaDiCaL 1.9.5 SAT solver for deterministic conflict-budgeted Tseitin-miter Combinational Equivalence Checking |
| [CaDiCaL](https://github.com/arminbiere/cadical) (bundled in PySAT) | `1.9.5` | MIT | Deterministic SAT solver powering formal XAG equivalence proofs |
| [FastAPI](https://github.com/fastapi/fastapi) | `>=0.115.0` | MIT | Miner HTTP endpoints (`/health`, `/v1/commit`, `/v1/reveal`) |
| [Uvicorn](https://github.com/encode/uvicorn) | `>=0.30.0` | BSD-3-Clause | ASGI server for miner nodes |
| [Pydantic](https://github.com/pydantic/pydantic) | `>=2.7.0` | MIT | Strict schema and topological DAG validation |
| [aiohttp](https://github.com/aio-libs/aiohttp) | `>=3.10.0` | Apache-2.0 | Asynchronous validator HTTP dispatch |
| [NumPy](https://github.com/numpy/numpy) | `>=1.26.0` | BSD-3-Clause | Numerical utilities |
| [Rich](https://github.com/Textualize/rich) | `>=13.7.0` | MIT | Terminal tables and demo output |
| Public-domain S-box specifications | PRESENT (Bogdanov et al., 2007), PRINCE (Borghoff et al., 2012), GIFT (Banik et al., 2017), SKINNY (Beierle et al., 2016) | Public specifications | Deterministic benchmark nonlinear cores for FHE/MPC circuit challenges |
