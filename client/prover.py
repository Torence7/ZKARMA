"""Proof generation for the wallet. STUB, like website/proofs.py's real
counterpart will be: once the common zk/zkage library exists, prove() will

  1. sign the transcript with the mDL's device key (the mdoc
     DeviceAuthentication over this SessionTranscript), and
  2. run the Longfellow prover over the mDL for `claim`, valid at `now`,

and return the proof as hex, which the website's proofs.verify() checks.

The transcript is already built for real (spec.build_transcript), so only
this function changes when the library lands.
"""
from __future__ import annotations

from config import DEV

DEV_PROOF = "dev-proof"  # what the website accepts in dev mode


def prove(transcript: bytes, now: str, claim: str) -> str:
    # --- the documented change: real Longfellow proof from the wallet's test mDL ---
    import os
    if os.environ.get("ZKARMA_MDL"):
        import sys
        from config import ROOT
        sys.path.insert(0, str(ROOT / "pki"))
        from integration.mdl_adapters import make_wallet_prover
        from zkarma_pki.mdl import Mdl
        return make_wallet_prover(Mdl.load(os.environ["ZKARMA_MDL"]))(transcript, now, claim)
    # --- end of change ---
    if DEV:
        return DEV_PROOF
    raise NotImplementedError(
        "Real proofs wait on the shared zk/zkage library. Run with ZKARMA_DEV=1 for now.")
