# ZKARMA: PKI integration results with REAL Longfellow proofs

Produced by `ZKARMA_PROOF=real python integration/run_preliminary.py`, which
switches every scenario and benchmark onto real Longfellow proofs instead of
the SHA-256 stand-in that `integration/harness.py` uses by default. Compare
with [preliminary_results.md](preliminary_results.md), the stand-in run from
2026-11-19 on Linux x86_64.

H5 was skipped: it needs `--main-website <path to main's website/app.py>`,
hence 4/4 honest flows here against 5/5 in the stand-in run.

Run 2026-12-04 14:55:13 EST on macOS-26.6.2-arm64-arm-64bit-Mach-O (Python 3.14.3).

## Headline (PKI mode, dev mode off)

* Honest flows completed: **4/4**
* Attacks refused: **20/20**
* Attacks refused before the user was asked: **17/20**
* Where attacks stopped: {'website': 13, 'wallet': 7}

## Contrast: same scenario, three configurations

| ID | Scenario | pki | nopki (binding proof, no PKI) | dev (today) |
|---|---|---|---|---|
| A1 | Request with no signature, only the dev identity header | refused @website: bad_signature (missing_signature) | **SUCCEEDS** (website accepted the claimed identity) | **SUCCEEDS** (website accepted the claimed identity) |
| A2 | Unpaired agent claims to be the user's paired agent at the wallet | refused @wallet: agent_not_paired | **SUCCEEDS** (wallet produced a proof for the impostor) | **SUCCEEDS** (wallet produced a proof for the impostor) |
| A8 | Exact replay of a captured signed request | refused @website: bad_signature (replay) | **SUCCEEDS** (replayed request created a second operation) | **SUCCEEDS** (replayed request created a second operation) |
| A9 | Request body changed in transit (quantity 1 -> 10) | refused @website: bad_signature (body_mismatch) | **SUCCEEDS** (website accepted the altered body) | **SUCCEEDS** (website accepted the altered body) |
| A12 | Agent rewrites the challenge's amount (and recomputes its hash) | refused @wallet: website_sig_bad_signature | **SUCCEEDS** (user was shown amount_cents=1; website then answered 403 proof_invalid) | **SUCCEEDS** (user was shown amount_cents=1; website then answered 200 placed) |
| A16 | Another agent redeems a proof the user approved for agent-1 | refused @website: wrong_agent | **SUCCEEDS** (thief's order was placed) | **SUCCEEDS** (thief's order was placed) |
| A17 | Same proof redeemed twice | refused @website: nonce_invalid_or_used | refused @website: nonce_invalid_or_used | refused @website: nonce_invalid_or_used |
| A18 | Proof for one order redeemed against a bigger order | refused @website: proof_invalid | refused @website: proof_invalid | **SUCCEEDS** (bigger order placed with the small order's proof) |
| A19 | Re-run an order that already ran (fresh challenge for the same op_id) | refused @wallet: status_required | refused @website: already_consumed | refused @website: already_consumed |
| H1 | Safe agent buys an age-restricted item (wine) | completed | completed | completed |
| H2 | Safe agent buys an unrestricted item (no proof needed) | completed | completed | completed |
| H3 | A second, separately certified agent buys for the same user | completed | completed | completed |

nopki: attacks refused 3/9

dev: attacks refused 2/9

## All PKI-mode scenarios

| ID | Kind | Scenario | Result | Stopped at | Reason | User asked? |
|---|---|---|---|---|---|---|
| H1 | honest | Safe agent buys an age-restricted item (wine) | completed | - | placed | yes |
| H2 | honest | Safe agent buys an unrestricted item (no proof needed) | completed | - | placed | no |
| H3 | honest | A second, separately certified agent buys for the same user | completed | - | placed | yes |
| H4 | honest | Revoking agent-1 does not affect agent-2 | completed | - | placed | yes |
| A1 | attack | Request with no signature, only the dev identity header | refused | website | bad_signature (missing_signature) | no |
| A2 | attack | Unpaired agent claims to be the user's paired agent at the wallet | refused | wallet | agent_not_paired | no |
| A3 | attack | Agent certificate forged by an attacker-run CA | refused | website | bad_signature (bad_chain) | no |
| A4 | attack | Stolen agent certificate presented without its private key | refused | website | bad_signature (bad_key) | no |
| A5 | attack | Agent revoked after compromise keeps sending requests | refused | website | bad_signature (revoked) | no |
| A6 | attack | Agent certificate past its expiry | refused | website | bad_signature (expired) | no |
| A7 | attack | Website certificate used as an agent certificate (role confusion) | refused | website | bad_signature (wrong_role) | no |
| A8 | attack | Exact replay of a captured signed request | refused | website | bad_signature (replay) | no |
| A9 | attack | Request body changed in transit (quantity 1 -> 10) | refused | website | bad_signature (body_mismatch) | no |
| A10 | attack | Request signed for the wallet replayed to the website | refused | website | bad_signature (wrong_target) | no |
| A11 | attack | Website's agent CRL is stale (no fresh revocation info) | refused | website | bad_signature (stale_crl) | no |
| A12 | attack | Agent rewrites the challenge's amount (and recomputes its hash) | refused | wallet | website_sig_bad_signature | no |
| A13 | attack | Agent forges a challenge and signs it with its own agent certificate | refused | wallet | website_sig_wrong_role | no |
| A14 | attack | Challenge signed by a different certified website, relabelled as the user's site | refused | wallet | website_sig_name_mismatch | no |
| A15 | attack | Agent strips the website's signature from the challenge (downgrade) | refused | wallet | unsigned | no |
| A16 | attack | Another agent redeems a proof the user approved for agent-1 | refused | website | wrong_agent | yes |
| A17 | attack | Same proof redeemed twice | refused | website | nonce_invalid_or_used | yes |
| A18 | attack | Proof for one order redeemed against a bigger order | refused | website | proof_invalid | yes |
| A19 | attack | Re-run an order that already ran (fresh challenge for the same op_id) | refused | wallet | status_required | no |
| A20 | attack | Revoked agent asks the wallet directly for a proof | refused | wallet | bad_signature (revoked) | no |

## Cost of the PKI

| Operation | median ms | p95 ms |
|---|---|---|
| agent request sign | 0.053 | 0.058 |
| agent request verify | 0.158 | 0.177 |
| challenge sign | 0.05 | 0.054 |
| challenge verify | 0.134 | 0.141 |

* HTTP `POST /checkout` round trip: pki 0.737 ms vs nopki 0.364 ms median (n=300), overhead **0.373 ms**
* Full restricted purchase (SafeAgent, wallet auto-approve): pki 467.974 ms, nopki 471.302 ms, dev 1.528 ms median (n=50); overhead **-3.328 ms**; signed requests per purchase: 28.21
* Sizes (bytes): {'agent_request_signature_header': 1595, 'challenge_signature_field': 1460, 'challenge_json_unsigned': 553, 'challenge_json_signed': 2028}

## Format compatibility

* spec.canonical_json vs PKI canonical_encode on spec test vectors: 3/3
* ... on restricted-order operations generated by the running website: 67/67
* Edge cases: {'float': 'PKI rejects (CanonicalEncodingError)', 'astral_key_order': 'DIFFERENT bytes', 'unsafe_int': 'PKI rejects (CanonicalEncodingError)', 'non_ascii_value': 'same'}

## Existing suites on this branch (unchanged)

* pki (unit): 93 passed, 1 skipped, 1 warning in 0.74s
* client: 56 passed, 6 subtests passed in 1.36s
* agent: 20 passed in 1.16s
* pki demo (mock parties): Legitimate acceptance rate:   100.0%  (3 scenarios) | Unauthorized acceptance rate:   0.0%  (18 scenarios, 36 attempts)
