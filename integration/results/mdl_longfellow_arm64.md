# Real Longfellow proofs over PKI-issued mDLs: Apple M4 (arm64)

Run 2026-12-04 with `integration/bench_mdl.py --n 30`. Each trial issues a test
mDL to a fresh device key and builds a fresh ZKARMA challenge, so every trial
exercises new ECDSA randomness on both the issuer and the device side.

Times depend heavily on the CPU and its instruction set. These numbers are
**not** comparable with [mdl_longfellow.json](mdl_longfellow.json), which was
taken on an x86_64 machine; the two are kept side by side for that reason.

**Machine:** Apple M4, 10 cores (4 performance + 6 efficiency), 16 GB RAM,
macOS 26.6.2 (Darwin 25.6.0). **Build:** rustc 1.99.0, `aarch64-apple-darwin`,
release profile with `lto = true`, `codegen-units = 1` and `target-cpu=native`.
**Circuit:** 480,913 bytes, ZK-spec version 7, one attribute, hash
`8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121`.

| Step | median | p95 | min | max |
|---|---|---|---|---|
| mDL issue | 0.46 ms | 0.51 ms | 0.29 ms | 0.57 ms |
| device sign | 0.06 ms | 0.07 ms | 0.05 ms | 0.07 ms |
| prove (wallet) | 298.09 ms | 308.98 ms | 294.85 ms | 345.03 ms |
| verify (website) | 135.03 ms | 142.32 ms | 133.33 ms | 142.82 ms |

`prove` is zkage's own timer; `verify` includes the subprocess round trip.

| Size | bytes |
|---|---|
| proof (median) | 360,452 |
| mdoc | 1,451 |
| issuer-signed | 1,684 |

Proof sizes match the x86_64 run to within run-to-run variation, as expected:
the proof format does not depend on the host.

All 30 trials proved, and the website accepted all 30. Each proof was then
replayed against a transcript differing only in the nonce, and all 30 were
rejected, which is the negative control for operation binding and replay
resistance.

The full measurement is in
[mdl_longfellow_arm64.json](mdl_longfellow_arm64.json).
