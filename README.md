# ZKARMA: Zero-Knowledge Authorization for Restricted, Malicious Agents

A CSE 588 project at the University of Michigan.

AI agents increasingly browse websites and place orders on behalf of users,
while more and more websites are legally required to check a visitor's age.
Today, an agent that reaches an age check either gives up or is handed the
user's ID, which exposes the user's personal details and gives the agent a
reusable secret.

ZKARMA lets an agent pass an age check without ever holding the user's
credential. When the website asks for proof of age, the agent forwards the
challenge to the user's **wallet**. The wallet shows the user exactly what the
agent is trying to do. If the user approves, the wallet returns a
zero-knowledge proof that the user is over 18. The proof reveals nothing else
and is bound to that site, that agent, that operation and that challenge, so a
malicious agent cannot reuse it elsewhere or pass it to another agent.

```
 Website ──challenge──▶ Agent ──▶ Wallet ──▶ user approves
 Website ◀────proof──── Agent ◀── Wallet ◀── ZK proof bound to site + agent + operation + nonce
```

## Team

| Member                                | Component                          |
|---------------------------------------|------------------------------------|
| Prithviraj Renjella Rajendra Prasad   | Client (wallet) and ZK proofs      |
| Torence Mwindaare                     | Website                            |
| Vijay Vittala Prabhakaran             | Agents                             |
| Kaustubh Hari Sethi                   | Public key infrastructure          |

## Where everything is

All the components are integrated on the **`prithvi`** branch: the client, ZK
prover/verifier, PKI, website and safe agent are merged there, and their test
suites pass together.

| Path                   | What it is |
|------------------------|------------|
| [`client/`](client/)   | The user's trusted wallet: shows each operation for consent and produces the proof |
| [`website/`](website/) | Demo shop: public catalog, signed challenges for age-restricted checkout, signed retry status, proof verification, optional entry check |
| [`agent/`](agent/)     | The safe agent: an LLM shopper that relays challenges and proofs without ever seeing them |
| [`pki/`](pki/)         | Test public key infrastructure: root and CAs, DMV, website and agent certificates, and test mDLs (ISO 18013-5) issued by the DMV |
| [`zk/`](zk/)           | `zkage`, a CLI around Google's Longfellow ZK that proves and verifies mDL age claims |
| [`spec/`](spec/)       | Shared message formats (operation, challenge, transcript, retry status) and test vectors |
| [`integration/`](integration/) | Adapters that connect the PKI and mDLs to the other modules, plus end-to-end and attack tests |
| [`ADOPTING_PKI.md`](ADOPTING_PKI.md) | How to run the whole system with the PKI and real proofs |

## Two ways to run it

- **Dev mode** (`ZKARMA_DEV=1`): no PKI. Agents identify themselves with a
  header, challenges are unsigned and the proof is the placeholder `dev-proof`.
  Start with [agent/README.md](agent/README.md).
- **PKI mode with real proofs**: the website signs its challenges and retry
  status, the agent signs every request with its certificate, and the wallet
  proves with Longfellow from a DMV-issued test mDL. Follow sections 2 and 3 of
  [ADOPTING_PKI.md](ADOPTING_PKI.md). On this branch the merge and
  `integration/main_hooks.patch` from section 1 are already applied, so skip
  that section.

Each hook for PKI mode does nothing unless its environment variable is set, so
dev mode keeps working as before.

**Known gap:** the agent doesn't yet pass the website's signed retry status on
to the wallet, so in PKI mode the wallet refuses an agent's retry after an
earlier approval (`status_required`). A first attempt is not affected. A fix is
pending in `agent/`.

## Tests

To run every suite and get a summary, use
[`scripts/run_tests.sh`](scripts/run_tests.sh) (add `--install` to install
every `requirements.txt` first; it uses `.venv/` if it exists). To run them one
at a time, from the repository root:

```bash
(cd client && python -m pytest -q)
python -m pytest -q agent                            # from the root: agent/http.py shadows the stdlib otherwise
(cd pki && python -m pytest -q)
python -m unittest discover -s website/tests
ZKARMA_PROOF=real python -m pytest -q integration    # needs zkage built, see zk/README.md
```

With the website and wallet running in PKI mode (ADOPTING_PKI.md section 3),
[`scripts/live_retry_check.py`](scripts/live_retry_check.py) checks retries
end to end: the wallet accepts only the website's genuine signed retry status,
and the website refuses an order that already ran. Usage is at the top of the
file.

Each directory's README has more detail.
