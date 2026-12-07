# ZKARMA performance benchmarks (proposal §4.1)

All numbers below are from **one machine in one session: Apple M4, 2026-12-06**,
10 cores (4 performance + 6 efficiency), 16 GB, macOS 26.6.2, Python 3.14.7.
Taken on **AC power with Low Power Mode off and the 1-minute load average below
5**. zkage built with rustc 1.99.0 for `aarch64-apple-darwin`, release profile,
`lto = true`, `codegen-units = 1`, `target-cpu=native`. Circuit 480,913 bytes,
ZK-spec version 7, one attribute (`age_over_18`). Proving is single-threaded:
there is no `rayon` in the lockfile and the process draws under one core.

Medians with p95, in milliseconds. Scope is §4.1 performance only; the security
evaluation is not covered here.

> **Power state changes these numbers by about 1.9x.** A spot check earlier on
> 2026-12-06, on battery at 12% with Low Power Mode on, came out roughly 1.9x
> slower on every single operation. Any re-run must state its power state.

## 1. Component times

### Proof layer — real Longfellow

`integration/bench_mdl.py --n 200`. Fresh device key and fresh challenge each
trial, so every trial exercises new ECDSA randomness on both sides.

| Component | median | p95 | n |
|---|---|---|---|
| mDL issue (test DMV) | 0.42 | 0.50 | 200 |
| device signature over transcript | 0.07 | 0.07 | 200 |
| **proof generation** (wall clock) | **294.50** | 321.60 | 200 |
| proof generation (zkage internal timer) | 287.65 | 313.77 | 200 |
| **proof verification** (wall clock) | **129.98** | 141.42 | 200 |

**Publish the wall-clock pair: 294.50 and 129.98.** Both are measured the same
way, in Python, around the zkage subprocess. `prove_ms` is zkage's own internal
timer and excludes the process spawn, so it is 6.85 ms lower; it is kept in the
JSON because the committed x86_64 baseline used it.

Reliability at n=200: **200/200** proofs generated, **200/200** verified against
their own transcript, **200/200** rejected when presented with a different
nonce.

### PKI layer — request and challenge signing

`integration/run_preliminary.py` with `ZKARMA_PROOF=real`.

| Component | median | p95 | n |
|---|---|---|---|
| agent request sign | 0.053 | 0.065 | 1000 |
| agent request verify | 0.166 | 0.180 | 1000 |
| challenge sign | 0.048 | 0.051 | 1000 |
| challenge verify | 0.146 | 0.154 | 1000 |

### Transport

`POST /checkout` round trip, local HTTP, n=300.

| Mode | median | p95 |
|---|---|---|
| pki | 0.638 | 0.758 |
| nopki | 0.329 | 0.384 |

PKI adds **0.309 ms** per signed request. Three runs on this machine span
0.309–0.373 ms, so treat it as about a third of a millisecond rather than a
precise figure.

## 2. End-to-end latency

Full restricted purchase — browse, checkout, challenge, wallet approval, proof,
redemption — driven by the safe agent with wallet auto-approve. n=50 per mode,
every purchase placed.

| Mode | median | p95 | what it includes |
|---|---|---|---|
| `pki` (full ZKARMA) | **457.38** | 538.96 | PKI + real Longfellow proof |
| `nopki` | 446.91 | 471.16 | real proof, no PKI |
| `dev` (**no-ZK baseline**) | **1.43** | 6.89 | neither |

**A full age-verified purchase costs ~457 ms end to end, against ~1.4 ms with no
zero-knowledge proof.** This is the §4.1 comparison "against requests without ZK
verification." The `dev` p95 of 6.89 is one slow trial against a 1.43 median.

Reading it:

- Of the ~456 ms added, **~294 ms is proving and ~130 ms verification** — about
  **93%** of the overhead is Longfellow, not ZKARMA.
- **The end-to-end ablation cannot resolve the PKI's cost.** Across two runs the
  `pki` minus `nopki` difference came out **-3.33 ms** (2026-12-04) and
  **+10.47 ms** (2026-12-06) — opposite signs, so it is noise. Use the figures
  that do resolve it: **0.309 ms** per request, or **1.267 ms** per purchase
  measured on the stand-in proof, where no 294 ms proof swamps it.

### The poll interval changes this number

The 457.38 ms above depends on a setting that exists only for benchmarking.
[agent/runtime.py:39](agent/runtime.py) ships `poll_interval=0.5`, but
[integration/harness.py:344](integration/harness.py) overrides it to `0.01`.
Measured on the M4, same purchase, real proofs, n=13 per interval:

| `poll_interval` | median | wallet requests/purchase |
|---|---|---|
| 0.01 (benchmark harness) | 440.9 ms | 22 |
| **0.5 (shipped default)** | **683.8 ms** | 3 |

A ~294 ms proof finishing inside a 500 ms sleep costs ~200 ms of dead wait, so
the shipped agent is about **55% slower** than the benchmark figure.

Both numbers are honest, but they answer different questions. ~457 ms is
ZKARMA's protocol and cryptographic cost. ~684 ms is what a user of the agent as
shipped would actually wait. **State the poll interval wherever the end-to-end
number appears**, or a reviewer will reasonably ask which one it is. Lowering
the default would close most of the gap and costs nothing cryptographically.

### Reproducing

```bash
ZKARMA_PROOF=real python integration/run_preliminary.py --out /tmp/zkarma-real
```

`ZKARMA_PROOF=real` is the switch that matters. Without it,
`integration/harness.py` defaults to `proof="binding"`, a SHA-256 stand-in, and
end-to-end comes out near 3 ms with no proof in it at all. Always pass `--out`
somewhere outside `integration/results/`, or the committed baseline is
overwritten in place.

## 3. Proof size and communication overhead

| Artifact | bytes |
|---|---|
| **proof** | **360,532** (min 358,996, max 361,556) |
| mdoc (mDL presented) | 1,450 |
| issuer-signed bytes | 1,683 |
| agent request signature header | 1,595 |
| challenge signature field | 1,460 |
| challenge JSON, unsigned | 553 |
| challenge JSON, signed | 2,028 |
| circuit file (one-time, not per request) | 480,913 |

Signing a challenge grows it 553 → 2,028 bytes, about 3.7x. But the proof is
**98.6% of the protocol bytes** — measured against the presented mDL, the signed
challenge and the request signature header combined, it is 71x all of them
together. Protocol framing is not where the cost is. Proof size is also
host-independent: the x86_64 run measured 360,148 bytes, within run-to-run
variation.

Signed requests per purchase: **25.08** on real proofs, against 4.0 with the
stand-in. This is not extra protocol work. Tracing one purchase gives:

| Signed request | count |
|---|---|
| `POST /checkout` (website) | 1 |
| `POST /authorize` (wallet) | 1 |
| `GET /authorize/<id>` (wallet, status poll) | 22 |
| `POST /redeem` (website) | 1 |

Only **3** are protocol messages. The rest are the agent polling the wallet
while the proof is generated ([agent/runtime.py:188](agent/runtime.py)). With
the stand-in proof the wallet answers on the first poll, so the count is 4. The
protocol is unchanged; the counter just scales with how long proving takes.

## 4. Not done

- Multi-round (1, 2, 5, 10, 20, 50) and concurrent-client scalability, both
  proposal stretch goals. `CONSUMED` is a set, so lookup is O(1); there is no
  batching by design; and `_lock` does not span verification. Multi-round is
  therefore linear by construction and concurrency is not lock-bound.
