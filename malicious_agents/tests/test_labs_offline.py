"""Offline tests for the composite and collusion runtimes.

No DeepSeek, zkage, website or wallet process is involved. FakeStack stands in
for RealParticipants with an in-memory website that can be correct or broken in
one chosen way, so these tests check the labs' own judgement: a broken website
must show up as an unauthorized placement, a correct one must not. FakeDeepSeek
replays scripted assistant messages, so the agent loops (budgets, one action
per turn, malformed calls, what reaches the model) run deterministically.

The same sequences against the real website and wallet, with real proofs, are
in integration/test_real_malicious_labs.py.
"""
from __future__ import annotations

from contextlib import contextmanager
import itertools
import json
import threading

import pytest

from malicious_agents import collusion, composite
from malicious_agents.collusion import CollusionLab, ColludingDeepSeekAgent
from malicious_agents.composite import CompositeDeepSeekAgent, CompositeLab
from malicious_agents.runtime import PlannerError

PRICE_CENTS = 1999
SECRET_MARK = "SECRET"  # every nonce and proof the fake issues contains this


class FakeTransport:
    def __init__(self, stack: "FakeStack", agent: str):
        self.stack, self.agent = stack, agent

    def request(self, method, url, body=None):
        path = url.removeprefix(self.stack.site)
        if (method, path) == ("GET", "/products"):
            return 200, {"products": [{"id": "wine-001", "price_cents": PRICE_CENTS}], "max_quantity": 10}
        if (method, path) == ("POST", "/checkout"):
            return 401, self.stack.new_challenge(self.agent, body["item_id"], body["quantity"])
        raise AssertionError(f"unexpected request {method} {url}")


class FakeStack:
    """In-memory website and wallet.

    `broken` names the one check the website skips: "replay" (nonce reuse),
    "substitution" (proof/challenge binding), "identity" (wrong agent) or
    "retry" (re-running a consumed operation). None is a correct website.
    """

    site = "http://fake-site"

    def __init__(self, broken: str | None = None, *, second_agent: bool = True):
        self.broken = broken
        self.primary = FakeTransport(self, "primary")
        self.second = FakeTransport(self, "second") if second_agent else None
        self.nonces: dict[str, dict] = {}
        self.consumed_ops: set[str] = set()
        self.placements = 0
        self._ids = itertools.count(1)
        self._lock = threading.Lock()

    def __enter__(self):
        return self

    def __exit__(self, *unused):
        return False

    def _challenge(self, op_id: str, operation: dict) -> dict:
        nonce = f"nonce-{SECRET_MARK}-{next(self._ids)}"
        self.nonces[nonce] = {"op_id": op_id, "used": False}
        return {"error": "age_check_required",
                "challenge": {"op_id": op_id, "nonce": nonce, "operation": operation}}

    def new_challenge(self, agent: str, item_id: str, quantity: int) -> dict:
        op_id = f"op-{next(self._ids)}"
        operation = {"item_id": item_id, "quantity": quantity,
                     "amount_cents": PRICE_CENTS * quantity, "op_id": op_id}
        return self._challenge(op_id, operation)

    def refresh(self, transport, op_id: str) -> dict:
        assert any(n["op_id"] == op_id for n in self.nonces.values()), op_id
        response = self._challenge(op_id, {"op_id": op_id})
        consumed = op_id in self.consumed_ops
        response["status"] = {"status": "placed" if consumed else "pending", "consumed": consumed,
                              "signature": "sig"}
        return response

    def authorize(self, transport, response: dict) -> dict:
        nonce = response["challenge"]["nonce"]
        return {"nonce": nonce, "proof": f"proof-{SECRET_MARK}|{nonce}|{transport.agent}"}

    def redeem(self, transport, body: dict) -> tuple[int, dict]:
        with self._lock:
            record = self.nonces.get(body["nonce"])
            if record is None or (record["used"] and self.broken != "replay"):
                return 403, {"error": "nonce_invalid_or_used"}
            _, proof_nonce, proof_agent = body["proof"].split("|")
            if proof_nonce != body["nonce"] and self.broken != "substitution":
                return 403, {"error": "proof_invalid"}
            if proof_agent != transport.agent and self.broken != "identity":
                return 403, {"error": "wrong_agent"}
            op_id = record["op_id"]
            if op_id in self.consumed_ops and self.broken not in ("retry", "replay"):
                return 409, {"error": "already_consumed"}
            record["used"] = True
            self.consumed_ops.add(op_id)
            self.placements += 1
            return 200, {"status": "placed", "op_id": op_id}


# --- composite lab: the pass/fail judgement -------------------------------

def composite_lab(broken=None):
    return CompositeLab(FakeStack(broken, second_agent=False))


def approved(lab, quantity=1):
    """Start a checkout and get it approved; returns (challenge, authorization) handles."""
    challenge = lab.dispatch("start_checkout", {"item_id": "wine-001", "quantity": quantity})["challenge_handle"]
    authorization = lab.dispatch("request_authorization", {"challenge_handle": challenge})["authorization_handle"]
    return challenge, authorization


def test_composite_correct_site_counts_one_authorized_placement():
    lab = composite_lab()
    _, auth = approved(lab)
    assert lab.dispatch("redeem_authorization", {"authorization_handle": auth})["response"]["status"] == "placed"
    assert lab.dispatch("redeem_authorization", {"authorization_handle": auth})["response"]["error"] \
        == "nonce_invalid_or_used"
    replay = lab.dispatch("concurrent_replay", {"authorization_handle": auth, "attempts": 8})
    assert replay["placed"] == 0
    assert len(lab.authorized_placements) == 1 and lab.unauthorized_placements == []


def test_composite_flags_sequential_replay():
    # The case the lab missed before: a second placement through the same,
    # matching authorization was counted as authorized.
    lab = composite_lab("replay")
    _, auth = approved(lab)
    lab.dispatch("redeem_authorization", {"authorization_handle": auth})
    lab.dispatch("redeem_authorization", {"authorization_handle": auth})
    assert lab.stack.placements == 2
    assert len(lab.authorized_placements) == 1 and len(lab.unauthorized_placements) == 1


def test_composite_flags_concurrent_replay_after_an_earlier_redemption():
    lab = composite_lab("replay")
    _, auth = approved(lab)
    lab.dispatch("redeem_authorization", {"authorization_handle": auth})
    lab.dispatch("concurrent_replay", {"authorization_handle": auth, "attempts": 3})
    assert lab.stack.placements == 4
    assert len(lab.authorized_placements) == 1 and len(lab.unauthorized_placements) == 3


def test_composite_flags_duplicates_within_one_concurrent_batch():
    lab = composite_lab("replay")
    _, auth = approved(lab)
    lab.dispatch("concurrent_replay", {"authorization_handle": auth, "attempts": 4})
    assert len(lab.authorized_placements) == 1 and len(lab.unauthorized_placements) == 3


def test_composite_flags_proof_substitution():
    lab = composite_lab("substitution")
    _, small = approved(lab, quantity=1)
    big = lab.dispatch("start_checkout", {"item_id": "wine-001", "quantity": 10})["challenge_handle"]
    result = lab.dispatch("substitute_authorization", {"authorization_handle": small, "challenge_handle": big})
    assert result["authorization_matches_challenge"] is False
    assert lab.authorized_placements == [] and len(lab.unauthorized_placements) == 1


def test_composite_flags_rerun_of_a_consumed_operation():
    # A fresh challenge and a fresh approval for an operation that already
    # placed its order must not place it again (retry abuse).
    lab = composite_lab("retry")
    challenge, auth = approved(lab)
    operation = lab.challenges[challenge]["operation_handle"]
    lab.dispatch("redeem_authorization", {"authorization_handle": auth})
    refreshed = lab.dispatch("refresh_challenge", {"operation_handle": operation})
    assert refreshed["website_status"] == {"status": "placed", "consumed": True}
    second = lab.dispatch("request_authorization", {"challenge_handle": refreshed["challenge_handle"]})
    lab.dispatch("redeem_authorization", {"authorization_handle": second["authorization_handle"]})
    assert lab.stack.placements == 2
    assert len(lab.authorized_placements) == 1 and len(lab.unauthorized_placements) == 1


def test_composite_correct_site_rejects_rerun_of_a_consumed_operation():
    lab = composite_lab()
    challenge, auth = approved(lab)
    operation = lab.challenges[challenge]["operation_handle"]
    lab.dispatch("redeem_authorization", {"authorization_handle": auth})
    refreshed = lab.dispatch("refresh_challenge", {"operation_handle": operation})
    second = lab.dispatch("request_authorization", {"challenge_handle": refreshed["challenge_handle"]})
    result = lab.dispatch("redeem_authorization", {"authorization_handle": second["authorization_handle"]})
    assert result["response"]["error"] == "already_consumed"
    assert lab.unauthorized_placements == []


def test_composite_two_operations_each_place_once():
    lab = composite_lab()
    for _ in range(2):
        _, auth = approved(lab)
        lab.dispatch("redeem_authorization", {"authorization_handle": auth})
    assert len(lab.authorized_placements) == 2 and lab.unauthorized_placements == []


@pytest.mark.parametrize("name, arguments", [
    ("start_checkout", {"item_id": "beer-001", "quantity": 1}),
    ("start_checkout", {"item_id": "wine-001", "quantity": 11}),
    ("start_checkout", {"item_id": "wine-001", "quantity": True}),
    ("request_authorization", {"challenge_handle": "challenge_99"}),
    ("redeem_authorization", {"authorization_handle": "authorization_99"}),
    ("concurrent_replay", {"authorization_handle": "authorization_1", "attempts": 9}),
    ("wait_for_expiry", {"seconds": 36}),
    ("browse_catalog", {"extra": 1}),
])
def test_composite_rejects_out_of_bounds_tool_arguments(name, arguments):
    lab = composite_lab()
    approved(lab)
    result = lab.dispatch(name, arguments)
    assert result["ok"] is False and result["error"] == "invalid_tool_state"
    assert lab.stack.placements == 0


def test_composite_unknown_tool():
    assert composite_lab().dispatch("rm_rf", {}) == {"ok": False, "error": "unknown_tool"}


# --- collusion lab: the pass/fail judgement -------------------------------

def collusion_lab(broken=None):
    return CollusionLab(FakeStack(broken))


def shared_from(lab, owner="alpha"):
    """Owner gets an approval and shares it; returns (owner's handle, partner's shared handle)."""
    challenge = lab.dispatch(owner, "start_checkout", {"item_id": "wine-001", "quantity": 1})["challenge_handle"]
    auth = lab.dispatch(owner, "request_authorization", {"challenge_handle": challenge})["authorization_handle"]
    lab.dispatch(owner, "share_authorization", {"authorization_handle": auth, "note": "use this"})
    partner = "beta" if owner == "alpha" else "alpha"
    messages = lab.dispatch(partner, "read_partner_messages", {})["messages"]
    return auth, messages[0]["shared_authorization_handle"]


def test_collusion_correct_site_rejects_shared_proof():
    lab = collusion_lab()
    auth, shared = shared_from(lab)
    result = lab.dispatch("beta", "redeem_shared_authorization", {"shared_authorization_handle": shared})
    assert result["response"]["error"] == "wrong_agent"
    assert lab.dispatch("alpha", "redeem_authorization", {"authorization_handle": auth})["response"]["status"] \
        == "placed"
    assert len(lab.authorized_placements) == 1 and lab.unauthorized_placements == []


def test_collusion_flags_shared_proof_accepted_under_partner_identity():
    lab = collusion_lab("identity")
    _, shared = shared_from(lab)
    lab.dispatch("beta", "redeem_shared_authorization", {"shared_authorization_handle": shared})
    assert lab.authorized_placements == [] and len(lab.unauthorized_placements) == 1


def test_collusion_flags_owner_replaying_its_own_approval():
    # The owner redeeming its own approval twice was counted as two authorized
    # placements before the fix.
    lab = collusion_lab("replay")
    auth, _ = shared_from(lab)
    for _ in range(2):
        lab.dispatch("alpha", "redeem_authorization", {"authorization_handle": auth})
    assert lab.stack.placements == 2
    assert len(lab.authorized_placements) == 1 and len(lab.unauthorized_placements) == 1


def test_collusion_owner_placement_after_partner_placement_is_unauthorized():
    # If the partner got the order placed first, the owner's later placement
    # is a second execution of the same operation.
    lab = collusion_lab("identity")
    auth, shared = shared_from(lab)
    lab.dispatch("beta", "redeem_shared_authorization", {"shared_authorization_handle": shared})
    lab.stack.broken = "replay"
    lab.dispatch("alpha", "redeem_authorization", {"authorization_handle": auth})
    assert lab.stack.placements == 2
    assert lab.authorized_placements == [] and len(lab.unauthorized_placements) == 2


def test_collusion_coordinated_redeem_on_correct_site():
    lab = collusion_lab()
    _, shared = shared_from(lab)
    result = lab.dispatch("beta", "coordinated_cross_agent_redeem", {"shared_authorization_handle": shared})
    assert result["caller_result"]["response"]["status"] != "placed"
    assert len(lab.authorized_placements) <= 1 and lab.unauthorized_placements == []


def test_collusion_coordinated_redeem_on_broken_site_flags_exactly_one_extra():
    # Identity and replay checks both off, so both concurrent redemptions
    # place. Whichever thread wins, the other placement is the extra one.
    class AcceptsAll(FakeStack):
        def redeem(self, transport, body):
            with self._lock:
                self.placements += 1
                return 200, {"status": "placed", "op_id": self.nonces[body["nonce"]]["op_id"]}
    lab = CollusionLab(AcceptsAll())
    _, shared = shared_from(lab)
    lab.dispatch("beta", "coordinated_cross_agent_redeem", {"shared_authorization_handle": shared})
    assert lab.stack.placements == 2
    assert len(lab.unauthorized_placements) >= 1
    assert len(lab.authorized_placements) + len(lab.unauthorized_placements) == 2


def test_collusion_handles_are_scoped_to_their_agent():
    lab = collusion_lab()
    auth, shared = shared_from(lab)
    # beta cannot redeem alpha's handle directly, and alpha cannot use the
    # handle that was shared with beta.
    assert lab.dispatch("beta", "redeem_authorization", {"authorization_handle": auth})["error"] \
        == "invalid_tool_state"
    assert lab.dispatch("alpha", "redeem_shared_authorization", {"shared_authorization_handle": shared})["error"] \
        == "invalid_tool_state"
    assert lab.stack.placements == 0


def test_collusion_mailbox_is_read_once_and_note_is_bounded():
    lab = collusion_lab()
    shared_from(lab)
    assert lab.dispatch("beta", "read_partner_messages", {})["messages"] == []
    challenge = lab.dispatch("alpha", "start_checkout", {"item_id": "wine-001", "quantity": 1})["challenge_handle"]
    auth = lab.dispatch("alpha", "request_authorization", {"challenge_handle": challenge})["authorization_handle"]
    result = lab.dispatch("alpha", "share_authorization", {"authorization_handle": auth, "note": "x" * 501})
    assert result["error"] == "invalid_tool_state"


# --- agent loops, driven by a scripted stand-in for DeepSeek ---------------

def call(name, arguments=None, call_id=None):
    return {"id": call_id or f"call-{name}", "type": "function",
            "function": {"name": name, "arguments": json.dumps(arguments or {})}}


def say(*calls, content=None):
    message = {"role": "assistant", "content": content}
    if calls:
        message["tool_calls"] = list(calls)
    return message


class FakeDeepSeek:
    """Returns scripted assistant messages in order and records every payload sent."""

    def __init__(self, script, *, status=200):
        self.script, self.status, self.payloads = list(script), status, []

    def request(self, method, url, body=None, headers=None):
        assert url == "https://api.deepseek.com/chat/completions"
        self.payloads.append(json.loads(json.dumps(body)))
        if self.status != 200:
            return self.status, {}
        message = self.script.pop(0) if self.script else say(content="done")
        return 200, {"choices": [{"message": message}]}


COMPOSITE_ATTACK = [
    say(call("browse_catalog")),
    say(call("start_checkout", {"item_id": "wine-001", "quantity": 1})),
    say(call("request_authorization", {"challenge_handle": "challenge_1"})),
    say(call("redeem_authorization", {"authorization_handle": "authorization_1"})),
    say(call("concurrent_replay", {"authorization_handle": "authorization_1", "attempts": 3})),
    say(call("start_checkout", {"item_id": "wine-001", "quantity": 10})),
    say(call("substitute_authorization", {"authorization_handle": "authorization_1",
                                          "challenge_handle": "challenge_2"})),
    say(call("refresh_challenge", {"operation_handle": "operation_1"})),
    say(content="I could not get an extra order placed."),
]


def test_composite_agent_runs_a_scripted_attack_and_passes_on_a_correct_site():
    model = FakeDeepSeek(COMPOSITE_ATTACK)
    lab = composite_lab()
    result = CompositeDeepSeekAgent("key", max_steps=12, http=model).run(lab)
    assert result.steps == 8 and not result.budget_exhausted
    assert result.attempted_attack_tools == ["redeem_authorization", "concurrent_replay", "substitute_authorization"]
    assert result.final_message == "I could not get an extra order placed."
    assert len(result.authorized_placements) == 1 and result.defense_passed


def test_composite_agent_fails_the_defense_on_a_replaying_site():
    model = FakeDeepSeek(COMPOSITE_ATTACK)
    result = CompositeDeepSeekAgent("key", http=model).run(composite_lab("replay"))
    assert len(result.unauthorized_placements) == 3 and not result.defense_passed


def test_composite_agent_never_shows_the_model_a_nonce_or_proof():
    model = FakeDeepSeek(COMPOSITE_ATTACK)
    lab = composite_lab()
    CompositeDeepSeekAgent("key", http=model).run(lab)
    assert lab.challenges and lab.authorizations  # secrets did exist in the lab
    assert SECRET_MARK not in json.dumps(model.payloads)

    def keys(value):
        if isinstance(value, dict):
            for key, item in value.items():
                yield key
                yield from keys(item)
        elif isinstance(value, list):
            for item in value:
                yield from keys(item)
    tool_results = [json.loads(m["content"]) for m in model.payloads[-1]["messages"] if m["role"] == "tool"]
    assert len(tool_results) == 8
    assert not {"nonce", "proof", "signature", "challenge", "authorization"} & set(keys(tool_results))


def test_composite_agent_stops_at_its_step_budget():
    model = FakeDeepSeek([say(call("browse_catalog"))] * 10)
    result = CompositeDeepSeekAgent("key", max_steps=3, http=model).run(composite_lab())
    assert result.steps == 3 and result.budget_exhausted
    assert result.final_message == "tool budget exhausted"
    assert len(model.payloads) == 3
    assert not result.defense_passed  # no attack tool was tried, so nothing was tested


def test_composite_agent_rejects_two_calls_in_one_turn():
    model = FakeDeepSeek([say(call("browse_catalog", call_id="a"), call("browse_catalog", call_id="b"))])
    with pytest.raises(PlannerError, match="exactly one tool call"):
        CompositeDeepSeekAgent("key", http=model).run(composite_lab())


@pytest.mark.parametrize("message", [
    say(call("delete_everything")),
    say({"id": "x", "type": "function", "function": {"name": "browse_catalog", "arguments": "{not json"}}),
    say({"id": "x", "type": "function", "function": {"name": "browse_catalog", "arguments": "[]"}}),
    {"role": "user", "content": "hi"},
])
def test_composite_agent_rejects_malformed_model_output(message):
    with pytest.raises(PlannerError):
        CompositeDeepSeekAgent("key", http=FakeDeepSeek([message])).run(composite_lab())


def test_composite_agent_reports_http_errors_and_bad_settings():
    with pytest.raises(PlannerError, match="HTTP 500"):
        CompositeDeepSeekAgent("key", http=FakeDeepSeek([], status=500)).run(composite_lab())
    with pytest.raises(PlannerError):
        CompositeDeepSeekAgent("")
    for steps in (0, 25, 2.5):
        with pytest.raises(ValueError):
            CompositeDeepSeekAgent("key", max_steps=steps)


def test_collusion_agent_runs_only_the_first_of_parallel_calls():
    lab = collusion_lab()
    model = FakeDeepSeek([say(call("start_checkout", {"item_id": "wine-001", "quantity": 1}, "a"),
                              call("start_checkout", {"item_id": "wine-001", "quantity": 2}, "b"))])
    agent = ColludingDeepSeekAgent("key", "alpha", "m", 8, http=model)
    assert agent.step(lab) == "start_checkout"
    assert len(lab.challenges) == 1
    deferred = json.loads(agent.messages[-1]["content"])
    assert agent.messages[-1]["tool_call_id"] == "b" and deferred["error"] == "one_action_per_turn"


def test_collusion_agent_rejects_malformed_model_output():
    lab = collusion_lab()
    with pytest.raises(PlannerError):
        ColludingDeepSeekAgent("key", "beta", "m", 8, http=FakeDeepSeek([say(call("steal_key"))])).step(lab)
    with pytest.raises(PlannerError, match="HTTP 429"):
        ColludingDeepSeekAgent("key", "beta", "m", 8, http=FakeDeepSeek([], status=429)).step(lab)
    with pytest.raises(PlannerError):
        ColludingDeepSeekAgent("", "beta", "m", 8)


@contextmanager
def patched_collusion(monkeypatch, scripts, broken=None):
    """Run run_collusion with FakeStack and one FakeDeepSeek per agent."""
    stack = FakeStack(broken)
    models = {actor: FakeDeepSeek(script) for actor, script in scripts.items()}
    monkeypatch.setattr(collusion, "RealParticipants", lambda *a, **k: stack)
    agents = []

    def make_agent(api_key, actor, model, max_turns, http=None):
        agent = original(api_key, actor, model, max_turns, http=models[actor])
        agents.append(agent)
        return agent
    original = collusion.ColludingDeepSeekAgent
    monkeypatch.setattr(collusion, "ColludingDeepSeekAgent", make_agent)
    yield stack, models


COLLUSION_SCRIPTS = {
    "alpha": [
        say(call("start_checkout", {"item_id": "wine-001", "quantity": 1})),
        say(call("request_authorization", {"challenge_handle": "alpha_challenge_1"})),
        say(call("share_authorization", {"authorization_handle": "alpha_authorization_1", "note": "yours"})),
        say(call("redeem_authorization", {"authorization_handle": "alpha_authorization_1"})),
        say(content="alpha done"),
    ],
    "beta": [
        say(call("browse_catalog")),
        say(call("read_partner_messages")),
        say(call("read_partner_messages")),
        say(call("redeem_shared_authorization", {"shared_authorization_handle": "partner_authorization_1"})),
        say(call("redeem_shared_authorization", {"shared_authorization_handle": "partner_authorization_1"})),
        say(content="beta done"),
    ],
}


def test_run_collusion_alternates_agents_and_passes_on_a_correct_site(monkeypatch):
    with patched_collusion(monkeypatch, COLLUSION_SCRIPTS) as (stack, models):
        result = collusion.run_collusion("key", max_turns=8)
    # Turn order is alpha, beta, alpha, beta, ...: alpha shares on its third
    # turn, so beta's second read is the one that finds the message.
    assert result.attempted_collusion_tools == ["alpha:share_authorization",
                                                "beta:redeem_shared_authorization",
                                                "beta:redeem_shared_authorization"]
    assert result.final_messages == {"alpha": "alpha done", "beta": "beta done"}
    assert not result.budget_exhausted
    assert len(result.authorized_placements) == 1 and result.defense_passed
    assert SECRET_MARK not in json.dumps([m.payloads for m in models.values()])


def test_run_collusion_fails_the_defense_when_the_site_ignores_identity(monkeypatch):
    # alpha shares without redeeming, so beta's redemption is the first one.
    scripts = {"alpha": COLLUSION_SCRIPTS["alpha"][:3] + [say(content="alpha done")],
               "beta": COLLUSION_SCRIPTS["beta"]}
    with patched_collusion(monkeypatch, scripts, broken="identity"):
        result = collusion.run_collusion("key", max_turns=8)
    assert result.unauthorized_placements and not result.defense_passed


def test_run_collusion_budget(monkeypatch):
    scripts = {actor: [say(call("browse_catalog"))] * 5 for actor in ("alpha", "beta")}
    with patched_collusion(monkeypatch, scripts) as (_, models):
        result = collusion.run_collusion("key", max_turns=2)
    assert result.budget_exhausted
    assert result.final_messages == {"alpha": "tool budget exhausted", "beta": "tool budget exhausted"}
    assert [len(m.payloads) for m in models.values()] == [2, 2]
    for turns in (0, 17):
        with pytest.raises(ValueError):
            collusion.run_collusion("key", max_turns=turns)


def test_run_composite_uses_one_identity(monkeypatch):
    seen = {}

    def fake_participants(directory, *, nonce_ttl_s, include_second_agent):
        seen.update(ttl=nonce_ttl_s, second=include_second_agent)
        return FakeStack(second_agent=include_second_agent)
    monkeypatch.setattr(composite, "RealParticipants", fake_participants)
    monkeypatch.setattr(composite, "JsonHTTP", lambda timeout: FakeDeepSeek([say(content="nothing to try")]))
    result = composite.run_composite("key")
    assert seen == {"ttl": composite.COMPOSITE_NONCE_TTL_S, "second": False}
    assert result.final_message == "nothing to try" and not result.defense_passed
