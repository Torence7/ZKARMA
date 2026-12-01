# Real-participant adversarial test results

Each case started the repository's website and wallet as separate local
processes with dev mode off. The wallet used a test DMV credential to generate
real Longfellow proofs. A `placed` response represents a simulated checkout.

| Case | Observed result | Outcome |
|---|---|---|
| Two-way proof exchange between paired agents | Both swapped redemptions returned HTTP 403 `wrong_agent`. Both operations stayed pending. Each agent then placed its own order after a fresh approval. | Pass |
| Concurrent exact replay | Twenty separately signed requests submitted the same nonce and proof. One placed the order. The other 19 returned HTTP 403 `nonce_invalid_or_used`. | Pass |
| Concurrent semantic replay | Twenty distinct approved proofs and nonces targeted one `op_id`. One placed the order. The other 19 returned HTTP 409 `already_consumed`. | Pass |

Both concurrent tests also confirmed that the website marked the operation
consumed. The targeted run passed all three cases. The broader integration and
PKI regression run passed 182 tests, with the optional ISO conformance check
skipped because `pymdoccbor` was unavailable.

[Commands to run the cases individually](../../REAL_PROOF_BASELINE.md#run-individual-adversarial-cases)
