# Real-proof safe-agent baseline

(On `prithvi`, which also merges this branch, `scripts/demo.sh` runs the setup
and the three terminals below for you; see the root README.)

The `malicious-agents` branch combines `main` (`de5e300`) and
`pki-integration` (`fa9a355`). The wallet/Longfellow implementation from
`prithvi` is already in main; its later `28bea3a` change is documentation.
The PKI hooks are integrated here: **do not reapply `integration/main_hooks.patch`.**
The mock adversarial suite and the real-proof integration tests are both
available on this branch.

## What runs

The safe agent signs HTTP requests using its certified key. The wallet checks
that identity and the website's signed challenge, shows the operation for user
consent, then generates fresh DeviceAuthentication and a real Longfellow proof
from its test-DMV mDL. The website verifies the proof against its trusted DMV
key and the origin/nonce/agent/operation transcript before placing the order.
The agent relays the website's signed status when requesting reauthorization
after a challenge refresh. The user must approve again.

The catalog is public. Only age-restricted checkout requests an age proof.
Orders are simulated. The PKI and credentials are local test material, not
government-issued credentials. DeepSeek selects the product; it does not
receive the credential, device key or proof.

## One-time setup

From the repository root (reuse the existing virtual environment if present):

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r pki/requirements.txt -r website/requirements.txt -r client/requirements.txt -r agent/requirements.txt

# Run inside zk/ so rustup selects the pinned toolchain.
(cd zk && cargo build --release --locked)
zk/target/release/zkage circuits --out zk/circuits-1attr.bin

mkdir -p .local/baseline
export PYTHONPATH="$PWD/pki${PYTHONPATH:+:$PYTHONPATH}"
python -m zkarma_pki.cli init .local/baseline/pki
python -m zkarma_pki.cli issue .local/baseline/pki website http://localhost:5050
python -m zkarma_pki.cli issue .local/baseline/pki agent safe-agent
python -m zkarma_pki.cli mdl-issue .local/baseline/pki .local/baseline/wallet_mdl.json
python client/wallet.py --state .local/baseline/wallet.json allow-origin http://localhost:5050
python client/wallet.py --state .local/baseline/wallet.json pair "$(python -m zkarma_pki.cli thumbprint .local/baseline/pki/issued/agent/safe-agent/cert.pem)" --name "Safe agent"
```

Keep `.local/` private and untracked. Do not rerun `init` over an existing PKI;
reuse it. Agent certificates expire after 24 hours by default; reissue and
pair the resulting thumbprint when needed.

## Run in three terminals

In each terminal, start in the repository root and activate `.venv`.
Unset `ZKARMA_DEV` and `ZKARMA_ENTRY_CHECK` if inherited from previous demos.

Website:

```sh
unset ZKARMA_DEV ZKARMA_ENTRY_CHECK
ZKARMA_PKI_DIR="$PWD/.local/baseline/pki" \
ZKARMA_ORIGIN=http://localhost:5050 ZKARMA_PORT=5050 python website/app.py
```

Wallet (approval stays in this terminal):

```sh
unset ZKARMA_DEV
ZKARMA_TRUST_BUNDLE="$PWD/.local/baseline/pki/trust_bundle" \
ZKARMA_MDL="$PWD/.local/baseline/wallet_mdl.json" \
ZKARMA_WALLET_ORIGIN=http://127.0.0.1:5060 \
python client/wallet.py --state .local/baseline/wallet.json serve --port 5060
```

Agent:

```sh
export ZKARMA_AGENT_KEY="$PWD/.local/baseline/pki/issued/agent/safe-agent/key.pem"
export ZKARMA_AGENT_CERT="$PWD/.local/baseline/pki/issued/agent/safe-agent/cert.pem"
python -m agent --site http://localhost:5050 --wallet http://127.0.0.1:5060 --item wine-001
```

Approve in the wallet; expect `"status": "placed"` in the agent. Try
`--item water-001` for a purchase without age authorization. To use DeepSeek,
replace `--item wine-001` with `--task "Buy one bottle of wine"`; the agent
reads `DEEPSEEK_API_KEY` or prompts for it without displaying or saving it.
No API key is needed for deterministic tests.

The CLI derives the PKI agent identity from the certificate, overriding the
development `--agent` label. Always use exact origins: `localhost` and
`127.0.0.1` are different. If changing the wallet URL, set
`ZKARMA_WALLET_ORIGIN` to the same origin used by `--wallet`.

`ZKARMA_DEV=1` enables the old development shortcuts. `dev-proof` is a literal
placeholder, not a ZK proof. Leave dev mode off for this baseline. The
integration harness also has a `bind:` stand-in mode for fast protocol tests;
use `ZKARMA_PROOF=real` when checking cryptographic integration.

## Verify

```sh
python -m unittest discover -s client/tests -q
python -m unittest discover -s agent/tests -q
python -m unittest discover -s website/tests -q
python -m pytest -q pki/tests tests
ZKARMA_PROOF=real python -m pytest -q integration
```

`integration/test_real_baseline.py` runs the actual website, wallet and agent
CLI as separate processes with dev mode off. It checks approval, denial,
unrestricted checkout, signed refresh and reauthorization, replay rejection,
and rejection of placeholder proofs and unsigned wallet requests. It fails
if the real binary/circuits are missing, rather than silently skipping.
The refresh test advances the relay's local expiry observation to avoid a
two-minute sleep; it still exercises actual signed refresh and wallet checks.
Other integration tests cover wrong-challenge proofs and untrusted issuers.
The optional ISO conformance cross-check requires `pymdoccbor`; its skip is
independent of the real Longfellow tests.

## Run individual adversarial cases

These tests use the real wallet and website processes, certified test agent
identities, and Longfellow proofs from the wallet's test mDL. Each test starts
its own processes and uses the wallet's terminal approval flow.

```sh
python -m pytest -q integration/test_real_baseline.py::test_colluding_agents_exchange_proofs
python -m pytest -q integration/test_real_baseline.py::test_concurrent_exact_replay
python -m pytest -q integration/test_real_baseline.py::test_concurrent_semantic_replay
```

[Individual test results](integration/results/real_adversarial_results.md)
