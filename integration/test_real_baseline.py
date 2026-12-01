"""Acceptance tests for the actual safe-agent, wallet and website entry points.

Requires the built zkage binary and circuits; missing artifacts fail this suite.
No monkeypatches of authentication, consent handling, proving or verification.
"""
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
for directory in (ROOT, ROOT / "pki", ROOT / "client"):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from agent.http import JsonHTTP, TransportError
from agent.runtime import SafeAgent
from integration.pki_adapters import AgentRequestSigner, SignedTransport, jwk_thumbprint
from store import Store
from zkarma_pki import PKI, Role
from zkarma_pki.mdl import MdlIssuer
import zkage


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
def baseline(tmp_path):
    assert zkage.available(), "Build zkage and circuits first; see REAL_PROOF_BASELINE.md"
    site_port, wallet_port = free_port(), free_port()
    while wallet_port == site_port:
        wallet_port = free_port()
    site, wallet = f"http://127.0.0.1:{site_port}", f"http://127.0.0.1:{wallet_port}"
    pki = PKI.create(tmp_path / "pki")
    pki.issue(Role.WEBSITE, site)
    cert, key = pki.issue(Role.AGENT, "safe-agent")
    mdl_path = tmp_path / "mdl.json"
    MdlIssuer.from_pki(pki).issue_to_new_device().save(mdl_path)
    jkt = jwk_thumbprint(cert.public_key())
    state = tmp_path / "wallet.json"
    store = Store(state)
    store.pair_agent(jkt, "Safe agent")
    store.allow_origin(site)
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("ZKARMA_", "ZKAGE_", "DEEPSEEK_"))}
    env.update(ZKAGE_BIN=str(zkage.ZKAGE), ZKAGE_CIRCUITS=str(zkage.CIRCUITS),
               PYTHONUNBUFFERED="1")
    processes, logs = [], []

    def start(name, command, settings, origin):
        path = tmp_path / (name + ".log")
        log = path.open("w")
        logs.append(log)
        proc = subprocess.Popen([sys.executable, *command], cwd=ROOT,
                                env={**env, **settings}, stdin=subprocess.PIPE,
                                stdout=log, stderr=subprocess.STDOUT, text=True)
        processes.append(proc)
        for _ in range(100):
            if proc.poll() is not None:
                break
            try:
                code, health = JsonHTTP(timeout=1).request("GET", origin + "/health")
                if code == 200:
                    assert health["pki"] and not health["dev"], health
                    return proc
            except TransportError:
                pass
            time.sleep(0.1)
        pytest.fail(f"{name} did not start:\n{path.read_text()}")

    try:
        start("website", ["website/app.py"],
              {"ZKARMA_PKI_DIR": str(pki.base), "ZKARMA_ORIGIN": site,
               "ZKARMA_PORT": str(site_port)}, site)
        wp = start("wallet", ["client/wallet.py", "--state", str(state), "serve",
                              "--port", str(wallet_port)],
                   {"ZKARMA_TRUST_BUNDLE": str(pki.base / "trust_bundle"),
                    "ZKARMA_MDL": str(mdl_path)}, wallet)
        agent_env = {**env,
                     "ZKARMA_AGENT_KEY": str(pki.base / "issued/agent/safe-agent/key.pem"),
                     "ZKARMA_AGENT_CERT": str(pki.base / "issued/agent/safe-agent/cert.pem")}
        transport = SignedTransport(AgentRequestSigner(key, cert), JsonHTTP(timeout=60))
        yield {"site": site, "wallet": wallet, "process": wp, "state": state,
               "env": agent_env, "transport": transport, "jkt": jkt, "logs": tmp_path}
    finally:
        for proc in reversed(processes):
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            proc.stdin.close()
        for log in logs:
            log.close()


def consent(baseline, answer):
    baseline["process"].stdin.write(answer + "\n")
    baseline["process"].stdin.flush()


def cli(baseline, item, expected):
    result = subprocess.run(
        [sys.executable, "-m", "agent", "--site", baseline["site"], "--wallet",
         baseline["wallet"], "--item", item, "--approval-timeout", "30"],
        cwd=ROOT, env=baseline["env"], capture_output=True, text=True, timeout=45)
    assert result.returncode == expected, result.stdout + result.stderr
    return result.stdout


def test_real_cli_approval_and_unrestricted_checkout(baseline):
    assert '"status": "placed"' in cli(baseline, "water-001", 0)
    assert Store(baseline["state"]).history() == []
    consent(baseline, "y")
    assert '"status": "placed"' in cli(baseline, "wine-001", 0)
    assert [record["decision"] for _, record in Store(baseline["state"]).history()] == ["approved"]


def test_real_cli_denial(baseline):
    consent(baseline, "n")
    assert '"status": "denied"' in cli(baseline, "wine-001", 1)
    assert [record["decision"] for _, record in Store(baseline["state"]).history()] == ["denied"]


def test_signed_refresh_reauthorization_and_replay(baseline):
    agent = SafeAgent(baseline["site"], baseline["wallet"], baseline["jkt"],
                      http=baseline["transport"], poll_interval=0.05, approval_timeout=30)
    agent.browse_products()
    first = agent.request_operation("wine-001")
    consent(baseline, "y")
    auth = agent.request_wallet_authorization(first["challenge_handle"])
    assert auth["status"] == "approved"
    assert len(bytes.fromhex(agent._proofs[auth["proof_handle"]]["proof"])) > 1000
    # Simulate the relay observing expiry after approval, without waiting 120s.
    agent._challenges[first["challenge_handle"]]["expires_at"] = 0
    assert agent.redeem(auth["nonce"], auth["proof_handle"])["status"] == "expired"
    fresh = agent.request_fresh_challenge(first["op_id"])
    status = agent._challenges[fresh["challenge_handle"]]["status"]
    assert status["signature"] and status["consumed"] is False
    consent(baseline, "y")
    auth = agent.request_wallet_authorization(fresh["challenge_handle"])
    assert auth["status"] == "approved"
    proof = agent._proofs[auth["proof_handle"]]["proof"]
    assert agent.redeem(auth["nonce"], auth["proof_handle"])["status"] == "placed"
    code, body = baseline["transport"].request("POST", baseline["site"] + "/redeem",
                                              {"nonce": auth["nonce"], "proof": proof})
    assert code in (403, 409), body
    assert len(Store(baseline["state"]).history()) == 2
    assert "Website status (signed)" in (baseline["logs"] / "wallet.log").read_text()


def test_placeholder_and_unsigned_requests_rejected(baseline):
    code, body = JsonHTTP().request("POST", baseline["wallet"] + "/authorize", {},
                                   {"X-Dev-Agent-Thumbprint": baseline["jkt"]})
    assert code == 401 and body["error"] == "bad_signature"
    transport, site = baseline["transport"], baseline["site"]
    code, body = transport.request("POST", site + "/checkout", {"item_id": "wine-001", "quantity": 1})
    assert code == 401
    code, body = transport.request("POST", site + "/redeem",
                                   {"nonce": body["challenge"]["nonce"], "proof": "dev-proof"})
    assert code == 403 and body["error"] == "proof_invalid"
