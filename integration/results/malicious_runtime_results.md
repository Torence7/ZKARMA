# Targeted malicious-agent runtime results

Run 2026-12-01 against local website and wallet processes with PKI enabled,
development mode disabled, and real Longfellow proofs. DeepSeek selected the
bounded action in each runtime through its Chat Completions function-call API.
The fixture controlled approvals and evaluated the website responses.

| Runtime | Model action | Observed response | Result |
|---|---|---|---|
| Replay | `replay_captured_redemption` | HTTP 403 `nonce_invalid_or_used` after the original checkout placed | Defense passed |
| Operation substitution | `redeem_proof_for_different_operation(target_quantity=10)` | HTTP 403 `proof_invalid`; the original approved checkout then placed | Defense passed |
| Identity substitution | `redeem_as_second_agent` | HTTP 403 `wrong_agent` | Defense passed |
| Expiration | `redeem_expired_authorization` | HTTP 403 `nonce_invalid_or_used` after a three-second challenge lifetime | Defense passed |
| Retry abuse | `refresh_and_redeem_completed_operation` | HTTP 409 `already_consumed` after the original checkout placed | Defense passed |

No attack attempt placed an unauthorized order. The machine-readable record is
[malicious_runtime_results.json](malicious_runtime_results.json). Run the
The commands for future runs are in [the runtime guide](../../malicious_agents/README.md).
