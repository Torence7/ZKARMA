# spec/ — shared ZKARMA formats

Started as a proposal for the group. Where each part stands:

| Part | Status |
|---|---|
| 1. One copy of the byte formats | Partly adopted. The client uses `zkarma_spec.py`; the website still has its own copies in `website/app.py`, and `client/tests/test_spec.py` checks that both give the same bytes |
| 2. Website-signed challenges | Adopted. In PKI mode `website/site_pki.py` signs every challenge over `signed_payload()` with the website's PKI certificate |
| 3. Signed operation status | Adopted. The website returns it in the `/operations/<op_id>/challenge` response, signed the same way in PKI mode |

## 1. One copy of the byte formats
`zkarma_spec.py` has `operation_hash()` and `build_transcript()` and gives
exactly the same bytes as the copies in `website/app.py`. `client/tests/test_spec.py`
checks this against `test_vectors.json` (regenerate with `python spec/make_vectors.py`).
Proposal: the website, client and agent all import from here, so the formats
can't drift apart.

## 2. Website-signed challenges
Add a `"signature"` field to the 401 challenge, covering every other field
(`signed_payload()`). The client then knows the nonce, time and operation came
from the site and not from the agent. The client already checks it and, in dev
mode, accepts challenges without one. In PKI mode the key is the website's PKI
certificate; in dev mode `stub_sign` / `stub_verify` stand in (a plain hash, so
**no security**).

## 3. Signed operation status (for retries)
When an agent asks the wallet again for an operation the user already approved,
the wallet asks the user again and shows what the website says about it:

```json
{"v": "zkarma-status-1", "site": "http://localhost:5050", "op_id": "...",
 "status": "placed", "consumed": true, "issued_at": 1794100000, "signature": "..."}
```

The website sends it in the `/operations/<op_id>/challenge` response, next to
the new challenge, and the agent passes it on to the wallet. Outside dev mode
the wallet refuses a retry that comes without a valid one.

## Dev-mode stubs and what replaces them in PKI mode
| Dev-mode stub | Where | PKI mode |
|---|---|---|
| `"dev-proof"` | `client/prover.py`, `website/app.py` | Real Longfellow proof via `zk/zkage` |
| `X-Dev-Agent-Thumbprint` header | `client/wallet.py`, `website/app.py` | Agent's requests signed with its PKI certificate |
| `stub_sign` / `stub_verify` | `spec/zkarma_spec.py` | Website's PKI certificate |
