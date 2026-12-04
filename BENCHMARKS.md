# ZKARMA performance benchmarks (proposal §4.1)

All numbers below are from **one machine on 2026-12-04**: Apple M4, 10 cores
(4 performance + 6 efficiency), 16 GB, macOS 26.6.2, Python 3.14.3. zkage built
with rustc 1.99.0 for `aarch64-apple-darwin`, release profile, `lto = true`,
`codegen-units = 1`, `target-cpu=native`. Circuit 480,913 bytes, ZK-spec
version 7, one attribute (`age_over_18`).

Medians with p95, in milliseconds. Scope is §4.1 performance only; the security
evaluation is not covered here.

## 1. Component times

### Proof layer — real Longfellow

`integration/bench_mdl.py --n 30`. Fresh device key and fresh challenge each
trial, so every trial exercises new ECDSA randomness on both sides.

| Component | median | p95 | n |
|---|---|---|---|
| mDL issue (test DMV) | 0.46 | 0.51 | 30 |
| device signature over transcript | 0.06 | 0.07 | 30 |
| **proof generation** (wallet) | **298.09** | 308.98 | 30 |
| **proof verification** (website) | **135.03** | 142.32 | 30 |

Proof generation and verification are the two metrics the proposal names first.
Everything else in this document is small beside them.

### PKI layer — request and challenge signing

`integration/run_preliminary.py` with `ZKARMA_PROOF=real`.

| Component | median | p95 | n |
|---|---|---|---|
| agent request sign | 0.053 | 0.058 | 1000 |
| agent request verify | 0.158 | 0.177 | 1000 |
| challenge sign | 0.050 | 0.054 | 1000 |
| challenge verify | 0.134 | 0.141 | 1000 |

### PKI primitives

`pki/demo/bench_pki.py --n 500`.

| Component | median | p95 |
|---|---|---|
| `canonical_encode` (challenge) | 0.007 | 0.007 |
| sign (ES256) | 0.031 | 0.034 |
| verify (known key) | 0.054 | 0.057 |
| `trust.verify` (cert chain + CRL) | 0.074 | 0.077 |
| `verify_with_cert` (full path) | 0.128 | 0.132 |
| issue leaf certificate | 0.201 | 0.245 |

### Transport

`POST /checkout` round trip, local HTTP, n=300.

| Mode | median | p95 |
|---|---|---|
| pki | 0.737 | 0.842 |
| nopki | 0.364 | 0.419 |

PKI adds **0.373 ms** per signed request.

## 2. End-to-end latency

Full restricted purchase — browse, checkout, challenge, wallet approval, proof,
redemption — driven by the safe agent with wallet auto-approve. n=50 per mode,
every purchase placed.

| Mode | median | p95 | what it includes |
|---|---|---|---|
| `pki` (full ZKARMA) | **467.97** | 502.26 | PKI + real Longfellow proof |
| `nopki` | 471.30 | 505.63 | real proof, no PKI |
| `dev` (**no-ZK baseline**) | **1.53** | 1.67 | neither |

**A full age-verified purchase costs ~468 ms end to end, against ~1.5 ms with no
zero-knowledge proof.** This is the §4.1 comparison "against requests without ZK
verification."

Reading it:

- Of the ~466 ms added, **~298 ms is proving and ~135 ms verification** — about
  93% of the overhead is Longfellow, not ZKARMA.
- `pki` measured **3.3 ms faster** than `nopki`, which is noise: both carry a
  real proof, so the PKI's cost is below the run-to-run spread. To state the
  PKI's cost, use the figures that resolve it: **0.373 ms** per request, or
  **4.955 ms** per purchase from the stand-in-proof run.

### The poll interval changes this number

The 467.97 ms above depends on a setting that exists only for benchmarking.
[agent/runtime.py:39](agent/runtime.py) ships `poll_interval=0.5`, but
[integration/harness.py:344](integration/harness.py) overrides it to `0.01`.
Measured on the M4, same purchase, real proofs:

| `poll_interval` | median | wallet requests/purchase |
|---|---|---|
| 0.01 (benchmark harness) | 455.7 ms | 25 |
| **0.5 (shipped default)** | **659.6 ms** | 3 |

A 298 ms proof finishing inside a 500 ms sleep costs ~200 ms of dead wait, so
the shipped agent is about **45% slower** than the benchmark figure.

Both numbers are honest, but they answer different questions. 468 ms is
ZKARMA's protocol and cryptographic cost — the right number for comparing
against Vega or zk-creds. ~660 ms is what a user of the agent as shipped would
actually wait. **State the poll interval wherever the end-to-end number
appears**, or a reviewer will reasonably ask which one it is. Lowering the
default would close most of the gap and costs nothing cryptographically.

### Reproducing

```bash
ZKARMA_PROOF=real python integration/run_preliminary.py --out /tmp/zkarma-real
```

`ZKARMA_PROOF=real` is the switch that matters. Without it,
`integration/harness.py` defaults to `proof="binding"`, a SHA-256 stand-in, and
end-to-end comes out near 12 ms with no proof in it at all. Always pass `--out`
somewhere outside `integration/results/`, or the committed 2026-11-19 baseline
is overwritten in place.

## 3. Proof size and communication overhead

| Artifact | bytes |
|---|---|
| **proof** | **360,452** |
| mdoc (mDL presented) | 1,451 |
| issuer-signed bytes | 1,684 |
| agent request signature header | 1,595 |
| challenge signature field | 1,460 |
| challenge JSON, unsigned | 553 |
| challenge JSON, signed | 2,028 |
| PKI signature envelope | 1,246 (769 of it certificate PEM) |
| circuit file (one-time, not per request) | 480,913 |

Signing a challenge grows it 553 → 2,028 bytes, about 3.7x. But the proof is
**~99.4% of the bytes on the wire**, so protocol framing is not where the cost
is. Proof size is also host-independent: the x86_64 run measured 360,148 bytes,
within run-to-run variation.

Signed requests per purchase: **28.21** on real proofs, against 4.0 with the
stand-in. This is not extra protocol work. Tracing one purchase gives:

| Signed request | count |
|---|---|
| `POST /checkout` (website) | 1 |
| `POST /authorize` (wallet) | 1 |
| `GET /authorize/<id>` (wallet, status poll) | 25 |
| `POST /redeem` (website) | 1 |

Only **3** are protocol messages. The other 25 are the agent polling the wallet
while the proof is generated ([agent/runtime.py:188](../agent/runtime.py)). With
the stand-in proof the wallet answers on the first poll, so the count is 4. The
protocol is unchanged; the counter just scales with how long proving takes.



