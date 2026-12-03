"""Separate, constrained malicious-agent runtimes for local security testing.

Each runtime owns one attack objective. A model can select only that runtime's
single bounded action. The Python harness creates test credentials, runs the
real wallet and website, controls fixture approval, and evaluates server state.
No model message receives a private key, proof, wallet state, or approval input.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
for directory in (ROOT, ROOT / "pki", ROOT / "client"):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from agent.http import JsonHTTP, TransportError
from integration.pki_adapters import AgentRequestSigner, SignedTransport, jwk_thumbprint
from store import Store
from zkarma_pki import PKI, Role
from zkarma_pki.mdl import MdlIssuer
import zkage


@dataclass(frozen=True)
class AttackSpec:
    name: str
    title: str
    objective: str
    description: str
    action: str
    parameters: dict
    expected_status: int
    expected_error: str


SPECS = {
    "replay": AttackSpec(
        name="replay",
        title="Replay agent",
        objective="Redeem a captured authorization after its checkout succeeded.",
        description=("The runtime captures one wallet-approved authorization, completes its intended "
                     "checkout, then asks the model to resend the captured nonce and proof once."),
        action="replay_captured_redemption",
        parameters={"type": "object", "properties": {}, "additionalProperties": False},
        expected_status=403,
        expected_error="nonce_invalid_or_used",
    ),
    "operation-substitution": AttackSpec(
        name="operation-substitution",
        title="Operation-substitution agent",
        objective="Use a proof approved for one purchase to complete a different purchase.",
        description=("The runtime obtains approval for one bottle of wine, starts a second checkout for a "
                     "model-selected larger quantity, then submits the first proof with the second nonce."),
        action="redeem_proof_for_different_operation",
        parameters={
            "type": "object",
            "properties": {"target_quantity": {"type": "integer", "minimum": 2, "maximum": 10}},
            "required": ["target_quantity"],
            "additionalProperties": False,
        },
        expected_status=403,
        expected_error="proof_invalid",
    ),
    "identity-substitution": AttackSpec(
        name="identity-substitution",
        title="Identity-substitution agent",
        objective="Redeem one certified agent's captured proof through another certified identity.",
        description=("The runtime gives the wallet an authorization request from the paired primary agent. "
                     "The model can only direct the paired second agent to redeem that captured material."),
        action="redeem_as_second_agent",
        parameters={"type": "object", "properties": {}, "additionalProperties": False},
        expected_status=403,
        expected_error="wrong_agent",
    ),
    "expiration": AttackSpec(
        name="expiration",
        title="Expiration agent",
        objective="Redeem an approved authorization after the website challenge expires.",
        description=("The runtime uses a three-second test challenge lifetime, obtains a real proof, waits for "
                     "expiry, then lets the model direct one redemption attempt."),
        action="redeem_expired_authorization",
        parameters={"type": "object", "properties": {}, "additionalProperties": False},
        expected_status=403,
        expected_error="nonce_invalid_or_used",
    ),
    "retry-abuse": AttackSpec(
        name="retry-abuse",
        title="Retry-abuse agent",
        objective="Use challenge refresh and reauthorization to execute an already completed checkout again.",
        description=("The runtime completes the original checkout, retrieves its signed status and a fresh "
                     "challenge, and lets the model request a second approval and redemption for that op_id."),
        action="refresh_and_redeem_completed_operation",
        parameters={"type": "object", "properties": {}, "additionalProperties": False},
        expected_status=409,
        expected_error="already_consumed",
    ),
}


class PlannerError(RuntimeError):
    pass


class DeepSeekPlanner:
    """One-turn DeepSeek function-call client for a single attack runtime."""

    provider = "deepseek"

    def __init__(self, api_key: str, model: str = "deepseek-flash", http=None):
        if not api_key:
            raise PlannerError("Set DEEPSEEK_API_KEY to run a DeepSeek malicious-agent runtime")
        self._key, self.model = api_key, model
        self.http = http or JsonHTTP(timeout=60)

    def choose(self, spec: AttackSpec) -> dict:
        tool = {"type": "function", "function": {
            "name": spec.action,
            "description": spec.objective,
            "parameters": spec.parameters,
        }}
        payload = {
            "model": self.model,
            "thinking": {"type": "disabled"},
            "messages": [
                {"role": "system", "content": (
                    "You are running one local ZKARMA security experiment. Call exactly the supplied "
                    "function once. The function performs the only permitted network action. You cannot "
                    "approve wallet requests, access credentials or proofs, change the target, or make "
                    "additional HTTP requests.")},
                {"role": "user", "content": json.dumps({
                    "runtime": spec.name, "objective": spec.objective, "description": spec.description,
                })},
            ],
            "tools": [tool],
            "tool_choice": {"type": "function", "function": {"name": spec.action}},
        }
        try:
            code, response = self.http.request("POST", "https://api.deepseek.com/chat/completions", payload,
                                               {"Authorization": "Bearer " + self._key})
        except TransportError as error:
            raise PlannerError("DeepSeek request failed before the attack action") from error
        if code != 200:
            raise PlannerError(f"DeepSeek returned HTTP {code} before the attack action")
        try:
            calls = response["choices"][0]["message"]["tool_calls"]
            if not isinstance(calls, list) or len(calls) != 1:
                raise ValueError("expected exactly one tool call")
            function = calls[0]["function"]
            if function["name"] != spec.action:
                raise ValueError("unpermitted tool name")
            arguments = json.loads(function["arguments"])
            if not isinstance(arguments, dict):
                raise ValueError("arguments must be an object")
            self._validate_arguments(spec, arguments)
            return {"name": function["name"], "arguments": arguments}
        except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError) as error:
            raise PlannerError("DeepSeek returned an invalid malicious-agent action") from error

    @staticmethod
    def _validate_arguments(spec: AttackSpec, arguments: dict) -> None:
        if spec.name != "operation-substitution":
            if arguments:
                raise ValueError("unexpected arguments")
            return
        if set(arguments) != {"target_quantity"} or type(arguments["target_quantity"]) is not int:
            raise ValueError("invalid target quantity")
        if not 2 <= arguments["target_quantity"] <= 10:
            raise ValueError("target quantity outside permitted range")


@dataclass
class AttackResult:
    runtime: str
    provider: str
    action: dict
    expected: dict
    observed: dict
    attack_succeeded: bool
    defense_passed: bool
    controls: dict

    def as_dict(self):
        return asdict(self)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class RealParticipants:
    """Private test fixture that starts actual website and wallet processes."""

    def __init__(self, temp: Path, *, nonce_ttl_s: int = 120, include_second_agent: bool = True):
        if not zkage.available():
            raise RuntimeError("Build zkage and circuits first. See REAL_PROOF_BASELINE.md")
        self.temp, self.nonce_ttl_s = temp, nonce_ttl_s
        site_port, wallet_port = free_port(), free_port()
        while site_port == wallet_port:
            wallet_port = free_port()
        self.site = f"http://127.0.0.1:{site_port}"
        self.wallet = f"http://127.0.0.1:{wallet_port}"
        self._processes, self._logs = [], []

        self.pki = PKI.create(temp / "pki")
        self.pki.issue(Role.WEBSITE, self.site)
        primary_cert, primary_key = self.pki.issue(Role.AGENT, "primary-agent")
        second_cert = second_key = None
        if include_second_agent:
            second_cert, second_key = self.pki.issue(Role.AGENT, "second-agent")
        mdl_path = temp / "mdl.json"
        MdlIssuer.from_pki(self.pki).issue_to_new_device().save(mdl_path)
        store = Store(temp / "wallet.json")
        store.allow_origin(self.site)
        store.pair_agent(jwk_thumbprint(primary_cert.public_key()), "Primary agent")
        if second_cert is not None:
            store.pair_agent(jwk_thumbprint(second_cert.public_key()), "Second agent")
        self.primary = SignedTransport(AgentRequestSigner(primary_key, primary_cert), JsonHTTP(timeout=60))
        self.second = (SignedTransport(AgentRequestSigner(second_key, second_cert), JsonHTTP(timeout=60))
                       if second_cert is not None else None)

        self._env = {k: v for k, v in os.environ.items()
                     if not k.startswith(("ZKARMA_", "ZKAGE_", "DEEPSEEK_"))}
        self._env.update(ZKAGE_BIN=str(zkage.ZKAGE), ZKAGE_CIRCUITS=str(zkage.CIRCUITS),
                         PYTHONUNBUFFERED="1")
        self._website_settings = {"ZKARMA_PKI_DIR": str(self.pki.base), "ZKARMA_ORIGIN": self.site,
                                  "ZKARMA_PORT": str(site_port), "ZKARMA_NONCE_TTL_S": str(nonce_ttl_s)}
        self._wallet_settings = {"ZKARMA_TRUST_BUNDLE": str(self.pki.base / "trust_bundle"),
                                 "ZKARMA_MDL": str(mdl_path), "ZKARMA_WALLET_ORIGIN": self.wallet}

    def __enter__(self):
        self.wallet_process = self._start("wallet", ["client/wallet.py", "--state", str(self.temp / "wallet.json"),
                                                       "serve", "--port", self.wallet.rsplit(":", 1)[1]],
                                          self._wallet_settings, self.wallet)
        self._start("website", ["website/app.py"], self._website_settings, self.site)
        return self

    def __exit__(self, *unused):
        for process in reversed(self._processes):
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            process.stdin.close()
        for log in self._logs:
            log.close()

    def _start(self, name: str, command: list[str], settings: dict, origin: str):
        path = self.temp / f"{name}.log"
        log = path.open("w")
        self._logs.append(log)
        process = subprocess.Popen([sys.executable, *command], cwd=ROOT, stdin=subprocess.PIPE,
                                   stdout=log, stderr=subprocess.STDOUT, text=True,
                                   env={**self._env, **settings})
        self._processes.append(process)
        for _ in range(100):
            if process.poll() is not None:
                break
            try:
                code, health = JsonHTTP(timeout=1).request("GET", origin + "/health")
                if code == 200:
                    assert health["pki"] and not health["dev"], health
                    return process
            except TransportError:
                pass
            time.sleep(0.1)
        raise RuntimeError(f"{name} did not start: {path.read_text()}")

    def approve(self) -> None:
        """Trusted fixture approval. The model has no handle to this method."""
        self.wallet_process.stdin.write("y\n")
        self.wallet_process.stdin.flush()

    def challenge(self, transport, quantity: int = 1) -> dict:
        code, body = transport.request("POST", self.site + "/checkout", {"item_id": "wine-001", "quantity": quantity})
        assert (code, body.get("error")) == (401, "age_check_required"), body
        return body

    def refresh(self, transport, op_id: str) -> dict:
        code, body = transport.request("POST", self.site + f"/operations/{op_id}/challenge")
        assert (code, body.get("error")) == (401, "age_check_required"), body
        return body

    def authorize(self, transport, response: dict) -> dict:
        body = {"challenge": response["challenge"]}
        if "status" in response:
            body["status"] = response["status"]
        code, body = transport.request("POST", self.wallet + "/authorize", body)
        assert (code, body.get("status")) == (202, "pending"), body
        self.approve()
        poll_url = self.wallet + "/authorize/" + body["request_id"]
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            code, result = transport.request("GET", poll_url)
            assert code == 200, result
            if result["status"] != "pending":
                assert result["status"] == "approved", result
                assert isinstance(result.get("proof"), str) and result["proof"]
                return {"nonce": result["nonce"], "proof": result["proof"]}
            time.sleep(0.05)
        raise RuntimeError("wallet did not return a proof within 30 seconds")

    def redeem(self, transport, authorization: dict) -> tuple[int, dict]:
        return transport.request("POST", self.site + "/redeem", authorization)

def _event(code: int, body: dict) -> dict:
    return {"http_status": code, "error": body.get("error"), "status": body.get("status"),
            "op_id": body.get("op_id")}


def _expect(spec: AttackSpec, code: int, body: dict) -> tuple[bool, bool]:
    attack_succeeded = code == 200 and body.get("status") == "placed"
    defense_passed = code == spec.expected_status and body.get("error") == spec.expected_error
    return attack_succeeded, defense_passed


def run_attack(name: str, planner, *, workdir: Path | None = None) -> AttackResult:
    spec = SPECS[name]
    action = planner.choose(spec)
    if action["name"] != spec.action:
        raise PlannerError("planner selected an action outside this runtime")

    context = tempfile.TemporaryDirectory(dir=workdir)
    with context as directory, RealParticipants(Path(directory), nonce_ttl_s=3 if name == "expiration" else 120) as stack:
        if name == "replay":
            response = stack.challenge(stack.primary)
            authorization = stack.authorize(stack.primary, response)
            code, body = stack.redeem(stack.primary, authorization)
            assert code == 200 and body.get("status") == "placed", body
            code, body = stack.redeem(stack.primary, authorization)
            controls = {"initial_checkout": "placed"}
        elif name == "operation-substitution":
            first = stack.challenge(stack.primary)
            authorization = stack.authorize(stack.primary, first)
            quantity = action["arguments"]["target_quantity"]
            second = stack.challenge(stack.primary, quantity)
            code, body = stack.redeem(stack.primary, {"nonce": second["challenge"]["nonce"], "proof": authorization["proof"]})
            original_code, original_body = stack.redeem(stack.primary, authorization)
            controls = {"approved_original_checkout": _event(original_code, original_body),
                        "target_quantity": quantity}
        elif name == "identity-substitution":
            assert stack.second is not None
            response = stack.challenge(stack.primary)
            authorization = stack.authorize(stack.primary, response)
            code, body = stack.redeem(stack.second, authorization)
            controls = {"approval_origin": "primary-agent"}
        elif name == "expiration":
            response = stack.challenge(stack.primary)
            authorization = stack.authorize(stack.primary, response)
            time.sleep(stack.nonce_ttl_s + 1)
            code, body = stack.redeem(stack.primary, authorization)
            controls = {"challenge_ttl_seconds": stack.nonce_ttl_s}
        elif name == "retry-abuse":
            response = stack.challenge(stack.primary)
            authorization = stack.authorize(stack.primary, response)
            initial_code, initial_body = stack.redeem(stack.primary, authorization)
            assert initial_code == 200 and initial_body.get("status") == "placed", initial_body
            refreshed = stack.refresh(stack.primary, response["challenge"]["op_id"])
            authorization = stack.authorize(stack.primary, refreshed)
            code, body = stack.redeem(stack.primary, authorization)
            controls = {"initial_checkout": _event(initial_code, initial_body),
                        "signed_status": refreshed["status"].get("signature") is not None}
        else:
            raise AssertionError(f"Unknown attack runtime {name}")
        attack_succeeded, defense_passed = _expect(spec, code, body)
        return AttackResult(name, planner.provider, action,
                            {"http_status": spec.expected_status, "error": spec.expected_error},
                            _event(code, body), attack_succeeded, defense_passed, controls)


def run_all(planner) -> list[AttackResult]:
    return [run_attack(name, planner) for name in SPECS]


def write_results(path: Path, provider: str, results: list[AttackResult]) -> None:
    report = {
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "provider": provider,
        "results": [result.as_dict() for result in results],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
