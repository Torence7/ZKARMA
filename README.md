# ZKARMA

CSE 588: Zero-Knowledge Authorization for Restricted, Malicious Agents.

This branch combines the current website and safe agent from `main` with the
PKI-issued test credentials and real Longfellow proof adapters from
`pki-integration`. The original mock-protocol adversarial suite is preserved.

Start with [REAL_PROOF_BASELINE.md](REAL_PROOF_BASELINE.md) for setup and verification.
The catalog is public; only restricted checkout requires wallet authorization.

- [Safe agent](agent/README.md)
- [PKI adoption reference](ADOPTING_PKI.md)
- [Existing adversarial suite](adversarial/README.md) (`tests/test_adversarial.py`)

Team: Vijay (agents), Prithvi (wallet/proofs), Torence (website), Kaustubh (PKI).
