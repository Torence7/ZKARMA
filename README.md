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
prover/verifier, PKI, website, safe agent and the malicious-agent test suites
are merged there, and their test suites pass together.

| Path                   | What it is |
|------------------------|------------|
| [`client/`](client/)   | The user's trusted wallet: shows each operation for consent and produces the proof |
| [`website/`](website/) | Demo shop: public catalog, signed challenges for age-restricted checkout, signed retry status, proof verification, optional entry check |
| [`agent/`](agent/)     | The safe agent: an LLM shopper that relays challenges and proofs without ever seeing them |
| [`pki/`](pki/)         | Test public key infrastructure: root and CAs, DMV, website and agent certificates, and test mDLs (ISO 18013-5) issued by the DMV |
| [`zk/`](zk/)           | `zkage`, a CLI around Google's Longfellow ZK that proves and verifies mDL age claims |
| [`spec/`](spec/)       | Shared message formats (operation, challenge, transcript, retry status) and test vectors |
| [`integration/`](integration/) | Adapters that connect the PKI and mDLs to the other modules, plus end-to-end and attack tests |
| [`malicious_agents/`](malicious_agents/) | Malicious agents driven by DeepSeek against the real website and wallet: five that each try one attack, a composite agent that chains them, and two colluding agents that share proofs |
| [`adversarial/`](adversarial/), [`tests/`](tests/) | The earlier adversarial suite against mock parties and the real PKI |
| [`REAL_PROOF_BASELINE.md`](REAL_PROOF_BASELINE.md) | How to set up and run the whole system with the PKI and real proofs |
| [`ADOPTING_PKI.md`](ADOPTING_PKI.md) | How the PKI hooks were added to each module (already done on this branch) |
| [`BENCHMARKS.md`](BENCHMARKS.md) | Performance (proposal §4.1): proving and verification times, end-to-end latency against a no-ZK baseline, proof size |
| [`benchmark_analysis.md`](benchmark_analysis.md) | Summary of every performance and security result so far, with all the tables and the caveats that still apply |
| [`scripts/`](scripts/) | `demo.sh` (live demo), `run_tests.sh` (every test suite), `llm_checks.py` (DeepSeek checks), `live_retry_check.py` (retries end to end) |

## Two ways to run it

- **Dev mode** (`ZKARMA_DEV=1`): no PKI. Agents identify themselves with a
  header, challenges are unsigned and the proof is the placeholder `dev-proof`.
  Start with [agent/README.md](agent/README.md).
- **PKI mode with real proofs**: the website signs its challenges and retry
  status, the agent signs every request with its certificate, and the wallet
  proves with Longfellow from a DMV-issued test mDL. The quickest way is
  [`scripts/demo.sh`](scripts/demo.sh), in two terminals: `scripts/demo.sh start`
  in one (it sets everything up, then runs the website and the wallet, whose
  prompts you answer there), and for example
  `scripts/demo.sh agent` (interactive: it asks what to buy) or
  `scripts/demo.sh agent --item wine-001` in the other. Run
  `scripts/demo.sh help` for the other commands. It needs `zkage` built
  first (see [zk/README.md](zk/README.md)). The manual steps are in
  [REAL_PROOF_BASELINE.md](REAL_PROOF_BASELINE.md). The PKI hooks are already
  in place on this branch, so don't apply `integration/main_hooks.patch`.

Each hook for PKI mode does nothing unless its environment variable is set, so
dev mode keeps working as before.

## Attacks tested

With real participants and real Longfellow proofs, the website rejected both
cross-agent redemption attempts, and each 20-request concurrent replay placed
exactly one checkout. DeepSeek-driven malicious agents tried replay, operation
substitution, identity substitution, expired authorizations and retry abuse.
One composite DeepSeek agent can now combine those avenues through a bounded,
multi-turn tool loop with one paired agent identity. A separate two-agent
DeepSeek runtime gives two separately certified agents for the same wallet user
a local proof-sharing channel and checks that cross-agent redemption is still
rejected. Neither placed an unauthorized order. The collusion run found that a
refused cross-agent redemption used up the rightful agent's nonce, a denial of
service that is now fixed
(gap 8 in [integration/README.md](integration/README.md#integration-gaps-found-need-a-team-decision)).

- [All results in one place, with tables](benchmark_analysis.md)
- [Results with real participants](integration/results/real_adversarial_results.md)
- [Malicious agents and how to run them](malicious_agents/README.md) (needs `DEEPSEEK_API_KEY`), and [their results](integration/results/malicious_runtime_results.md)
- [Composite-agent result](integration/results/composite_malicious_agent_results.md)
- [Colluding-agent result](integration/results/colluding_malicious_agent_results.md)
- [Commands for each case](REAL_PROOF_BASELINE.md#run-individual-adversarial-cases)
- [The earlier adversarial suite against mock parties](adversarial/README.md)

## Tests

To run every suite and get a summary, use
[`scripts/run_tests.sh`](scripts/run_tests.sh) (add `--install` to install
every `requirements.txt` first; it uses `.venv/` if it exists). Add `--llm` to
also run the checks that use DeepSeek
([`scripts/llm_checks.py`](scripts/llm_checks.py)): the five individual
malicious agents, one composite malicious agent, two colluding malicious
agents, and the safe agent shopping
from plain-language tasks. These need
`DEEPSEEK_API_KEY` set in your environment (`export DEEPSEEK_API_KEY=<your key>`)
and use your DeepSeek credits, so they only run when asked for. To run the
suites one at a time, from the repository root:

```bash
(cd client && python -m pytest -q)
python -m pytest -q agent                            # from the root: agent/http.py shadows the stdlib otherwise
(cd pki && python -m pytest -q)
python -m pytest -q tests                            # earlier adversarial suite (mock parties)
python -m unittest discover -s website/tests
python -m pytest -q malicious_agents                 # composite and collusion labs, with a fake website and scripted model: no DeepSeek or zkage
ZKARMA_PROOF=real python -m pytest -q integration    # needs zkage built, see zk/README.md; includes the real-participant attack tests
                                                     # and the composite and collusion labs replayed without an LLM
```

With the live demo running (`scripts/demo.sh start`), `scripts/demo.sh retry-check`
runs [`scripts/live_retry_check.py`](scripts/live_retry_check.py), which checks
retries end to end: the wallet accepts only the website's genuine signed retry
status, and the website refuses an order that already ran. Approve its three
prompts in the wallet.

Performance numbers are in [BENCHMARKS.md](BENCHMARKS.md), and every performance and security result is summarized in [benchmark_analysis.md](benchmark_analysis.md). Each directory's README has more detail.
