# ZKARMA

CSE 588: Zero-Knowledge Authorization for Restricted, Malicious Agents.

This branch combines the current website and safe agent from `main` with the
PKI-issued test credentials and real Longfellow proof adapters from
`pki-integration`. The original mock-protocol adversarial suite is preserved.

The catalog is public. Only restricted checkout requires wallet authorization.
See the [real-proof baseline](REAL_PROOF_BASELINE.md) for setup and verification.

## Real-participant adversarial tests

The website rejected both cross-agent redemption attempts. Each 20-request
concurrent replay test placed exactly one simulated checkout. All three tests
use real Longfellow proofs from the wallet.

- [Individual test results](integration/results/real_adversarial_results.md)
- [Commands to run each case](REAL_PROOF_BASELINE.md#run-individual-adversarial-cases)
- [Targeted DeepSeek malicious-agent runtimes](malicious_agents/README.md)
- [Targeted runtime results](integration/results/malicious_runtime_results.md)

## Project references

- [Safe agent](agent/README.md)
- [PKI adoption reference](ADOPTING_PKI.md)
- [Mock-protocol adversarial suite](adversarial/README.md)

Team: Vijay (agents), Prithvi (wallet/proofs), Torence (website), Kaustubh (PKI).
