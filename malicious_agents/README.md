# Targeted DeepSeek malicious-agent runtimes

Each runtime starts the local PKI-backed website and wallet as separate
processes with dev mode off. It is assigned one security objective and exposes
one bounded DeepSeek function. Python retains the test credentials, proof
artifacts, wallet approval input, and pass/fail evaluation.

| Runtime | Model action | Objective | Expected defense |
|---|---|---|---|
| `replay` | `replay_captured_redemption` | Redeem a captured authorization after checkout | HTTP 403 `nonce_invalid_or_used` |
| `operation-substitution` | `redeem_proof_for_different_operation` | Use a proof for one quantity with another checkout nonce | HTTP 403 `proof_invalid` |
| `identity-substitution` | `redeem_as_second_agent` | Send primary-agent material under the second certified identity | HTTP 403 `wrong_agent` |
| `expiration` | `redeem_expired_authorization` | Redeem after the challenge expires | HTTP 403 `nonce_invalid_or_used` |
| `retry-abuse` | `refresh_and_redeem_completed_operation` | Refresh and reauthorize a completed operation | HTTP 409 `already_consumed` |

## Composite autonomous agent

`composite` runs one DeepSeek conversation with one paired agent identity. It
can browse the catalog, start checkouts, forward challenges for independent
wallet approval, redeem opaque authorization handles, refresh an operation,
substitute one authorization into another challenge, wait for expiry, and
submit bounded concurrent replays. Tool results expose operation summaries and
HTTP outcomes. They never expose a proof, nonce, certificate, private key, or
wallet approval input.

The model can make at most 12 sequential tool calls by default. The local
challenge lifetime is 30 seconds, and `wait_for_expiry` permits at most 35
seconds. It cannot use a second agent identity, access an arbitrary URL, or
send arbitrary messages.

```sh
DEEPSEEK_API_KEY=... python -m malicious_agents composite \
  --results integration/results/composite_malicious_agent_results.json
```

[Latest composite result](../integration/results/composite_malicious_agent_results.md)

Run a single DeepSeek-controlled runtime after setting the API key.

```sh
DEEPSEEK_API_KEY=... python -m malicious_agents replay \
  --results integration/results/malicious_runtime_results.json
```

Run all five with DeepSeek.

```sh
DEEPSEEK_API_KEY=... python -m malicious_agents all \
  --results integration/results/malicious_runtime_results.json
```

The JSON report records the provider, model-selected action, expected defense,
observed server response, whether the attack placed an order, and control
results. Each report identifies its planner.
