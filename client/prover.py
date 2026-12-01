"""Generate fresh DeviceAuthentication and a real Longfellow proof.

ZKARMA_MDL selects the wallet's PKI-issued test credential. The explicitly
enabled development mode retains the original placeholder for isolated tests.
"""
from __future__ import annotations

from config import DEV

DEV_PROOF = "dev-proof"  # what the website accepts in dev mode


def prove(transcript: bytes, now: str, claim: str) -> str:
    import os
    if os.environ.get("ZKARMA_MDL"):
        import sys
        from config import ROOT
        sys.path.insert(0, str(ROOT / "pki"))
        from integration.mdl_adapters import make_wallet_prover
        from zkarma_pki.mdl import Mdl
        return make_wallet_prover(Mdl.load(os.environ["ZKARMA_MDL"]))(transcript, now, claim)
    if DEV and not os.environ.get("ZKARMA_TRUST_BUNDLE"):
        return DEV_PROOF
    raise RuntimeError("Set ZKARMA_MDL to the wallet's test credential and build zkage (REAL_PROOF_BASELINE.md).")
