"""Live check of retries in PKI mode: the website's signed retry status, end to end.

Acts as a signing agent against a running website and wallet, and checks that
the wallet only accepts a retry with a genuine signed status from the website,
and that the website refuses an order that already ran.

Needs the website and wallet from ADOPTING_PKI.md section 3 already running
(website with ZKARMA_PKI_DIR, wallet with ZKARMA_TRUST_BUNDLE and ZKARMA_MDL).
Approve each of the 3 prompts in the wallet terminal. From the repo root:

    export ZKARMA_AGENT_KEY=pki/pki_out/issued/agent/safe-agent/key.pem
    export ZKARMA_AGENT_CERT=pki/pki_out/issued/agent/safe-agent/cert.pem
    python scripts/live_retry_check.py

Exits 0 if every step behaves as expected.

Temporary: replace with a test in the agent's suite once the agent forwards
the website's retry status to the wallet.
"""
from __future__ import annotations

import copy
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "pki")]

from agent.http import JsonHTTP  # noqa: E402
from integration.pki_adapters import AgentRequestSigner, SignedTransport  # noqa: E402
from zkarma_pki import load_cert, load_private_key  # noqa: E402

SITE = os.environ.get("ZKARMA_SITE", "http://localhost:5050")
WALLET = os.environ.get("ZKARMA_WALLET", "http://127.0.0.1:5060")
ITEM = {"item_id": "wine-001", "quantity": 1}

failures = 0


def check(step: str, ok: bool, **details) -> None:
    global failures
    failures += not ok
    print(f"[{'PASS' if ok else 'FAIL'}] {step}  {json.dumps(details, default=str)}")


def main() -> int:
    for var in ("ZKARMA_AGENT_KEY", "ZKARMA_AGENT_CERT"):
        if not os.environ.get(var):
            sys.exit(f"Set {var} (see the docstring at the top of this file).")
    transport = SignedTransport(
        AgentRequestSigner(load_private_key(os.environ["ZKARMA_AGENT_KEY"]),
                           load_cert(os.environ["ZKARMA_AGENT_CERT"])), JsonHTTP())

    def call(method, url, body=None):
        return transport.request(method, url, body)

    def authorize(challenge, status=None):
        """Ask the wallet and wait for the user's answer."""
        body = {"challenge": challenge} | ({"status": status} if status is not None else {})
        code, r = call("POST", WALLET + "/authorize", body)
        if code != 202:
            return code, r
        print("       ... approve the prompt in the wallet terminal")
        while True:
            code, answer = call("GET", WALLET + "/authorize/" + r["request_id"])
            if answer.get("status") != "pending":
                return code, answer
            time.sleep(0.2)

    def rechallenge(op_id):
        code, body = call("POST", SITE + f"/operations/{op_id}/challenge")
        return code, body.get("challenge"), body.get("status")

    def summary(status):
        return {k: (status or {}).get(k) for k in ("status", "consumed")}

    # 1. A normal checkout gets a signed challenge.
    code, body = call("POST", SITE + "/checkout", ITEM)
    ch = body.get("challenge") or {}
    op_id = ch.get("op_id")
    check("1  checkout gives a signed challenge", code == 401 and bool(ch.get("signature")), code=code)
    if not op_id:
        return 1

    # 2. The user approves, but the agent "loses" the proof and never redeems it.
    code, answer = authorize(ch)
    check("2  first approval gives a proof (not redeemed)",
          answer.get("status") == "approved" and bool(answer.get("proof")), status=answer.get("status"))

    # 3. A fresh challenge for the same operation comes with a signed status.
    code, ch2, status = rechallenge(op_id)
    check("3  re-challenge gives a signed status: pending, not run",
          code == 401 and bool((status or {}).get("signature"))
          and summary(status) == {"status": "pending", "consumed": False}, status=summary(status))

    # 4a. No status (what the agent sends today): the wallet can't tell if it ran.
    code, answer = authorize(ch2)
    check("4a retry without status is refused",
          code == 422 and answer.get("error") == "status_required", code=code, answer=answer)

    # 4b. A forged status claiming it already ran: the signature no longer matches.
    forged = copy.deepcopy(status)
    forged.update(status="placed", consumed=True)
    code, answer = authorize(ch2, forged)
    check("4b retry with a tampered status is refused",
          code == 422 and answer.get("error") == "status_required", code=code, answer=answer)

    # 4c. The genuine status: the user sees "signed: pending, has not run" and approves.
    code, answer = authorize(ch2, status)
    placed = False
    if answer.get("status") == "approved":
        code, body = call("POST", SITE + "/redeem", {"nonce": answer["nonce"], "proof": answer["proof"]})
        placed = code == 200 and body.get("status") == "placed"
    check("4c retry with the genuine signed status is placed", placed, code=code)

    # 5. After it ran, the signed status says so, and the website refuses it again
    #    even if the user approves anyway.
    code, ch3, status3 = rechallenge(op_id)
    check("5  re-challenge after placing says: placed, already ran",
          summary(status3) == {"status": "placed", "consumed": True}, status=summary(status3))
    code, answer = authorize(ch3, status3)
    if answer.get("status") == "approved":
        code, body = call("POST", SITE + "/redeem", {"nonce": answer["nonce"], "proof": answer["proof"]})
        check("5  redeeming it again is refused",
              code == 409 and body.get("error") == "already_consumed", code=code, body=body)
    else:
        check("5  user denied the repeat (approve it to test the website's refusal)",
              True, status=answer.get("status"))

    print("\nAll checks passed." if not failures else f"\n{failures} check(s) failed.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
