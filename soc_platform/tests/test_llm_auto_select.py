"""Automatic model choice: a feature without a model chosen by an administrator gets the most suitable, most efficient
model for each call - by the kind of work and the size of its input - and an unusable answer is asked once more of
the next model up. An administrator's choice always wins; the choice is recorded on every call."""

from __future__ import annotations

import json

from soc_platform.core.models import LLMCall
from soc_platform.llm.gateway import Completion
from soc_platform.llm.usage_policy import (
    KNOWN_WORKFLOWS,
    WORKFLOW_DEMAND,
    UsagePolicyStore,
    auto_ladder,
    auto_pool,
    capability,
    defaults,
    rule_for,
    validate,
)
from soc_platform.tests.test_llm_usage import ADMIN, EVIDENCE, NamedModel, client, gw, save, settings  # noqa: F401

POOL = {"auto_models": ["gpt-4.1-nano", "gpt-4.1-mini", "gpt-4.1"]}
LONG = "x" * 60_000          # ~15k tokens of input


def rows(session):
    return session.query(LLMCall).all()


def routing(session, model):
    """Why the call on ``model`` used it (rows in one clock tick share a time, so look them up by model)."""
    return next(r.routing for r in rows(session) if r.requested_model == model)


def test_every_feature_says_what_it_asks_of_a_model():
    assert set(WORKFLOW_DEMAND) == set(KNOWN_WORKFLOWS)
    assert all(v in (1, 2, 3) for v in WORKFLOW_DEMAND.values())


def test_capability_is_read_from_the_model_name():
    assert [capability(n) for n in ("gpt-4.1-nano", "gpt-4.1-mini", "gpt-4.1", "claude-opus-5", "gemini-2.5-flash-lite",
                                    "claude-haiku-4-5", "GPT 6 Sol")] == [1, 2, 3, 4, 1, 2, 3]


def test_each_call_gets_the_least_capable_model_that_suits_the_work(session):
    save(session, POOL)
    m = NamedModel()
    g = gw(session, m)
    g.grounded("intelligence.plan", "q", EVIDENCE, tier="small")          # a short structured choice
    g.grounded("phishing.explanation", "q", EVIDENCE, tier="small")       # routine narrative
    g.grounded("incident.summary", "q", EVIDENCE, tier="large")           # reasoning across sources
    assert [c["model"] for c in m.calls] == ["gpt-4.1-nano", "gpt-4.1-mini", "gpt-4.1"]
    assert all(r.routing.startswith("auto: ") for r in rows(session))
    assert "routine narrative" in routing(session, "gpt-4.1-mini")


def test_a_long_input_moves_the_call_to_a_larger_model(session):
    save(session, POOL)
    m = NamedModel()
    gw(session, m).grounded("phishing.explanation", LONG, EVIDENCE, tier="small")
    assert m.calls[-1]["model"] == "gpt-4.1"
    assert "long input" in routing(session, "gpt-4.1")


def test_a_model_an_administrator_chose_for_a_feature_always_wins(session):
    save(session, {**POOL, "workflows": {"phishing.explanation": {"model": "gpt-4.1-nano"}}})
    m = NamedModel()
    gw(session, m).grounded("phishing.explanation", LONG, EVIDENCE, tier="small")
    assert m.calls[-1]["model"] == "gpt-4.1-nano"
    assert routing(session, "gpt-4.1-nano") == "chosen for this feature"


def test_with_automatic_choice_off_the_size_defaults_apply_as_before(session):
    save(session, {**POOL, "auto_select": False})
    m = NamedModel()
    g = gw(session, m)
    g.grounded("intelligence.plan", LONG, EVIDENCE, tier="small")
    g.grounded("incident.summary", "q", EVIDENCE, tier="large")
    assert [c["model"] for c in m.calls] == ["gpt-4.1-mini", "gpt-4.1"]
    assert routing(session, "gpt-4.1-mini") == "default model for small work"


class Picky(NamedModel):
    """The smallest model answers badly: not JSON, or statements that cite nothing it was given."""

    def __init__(self, bad: str) -> None:
        super().__init__()
        self.mode = bad

    def complete(self, system, user, *, tier, max_tokens=None, model=None):
        out = super().complete(system, user, tier=tier, max_tokens=max_tokens, model=model)
        if model == "gpt-4.1-nano":
            if self.mode == "prose":
                return Completion("Sure! Here is a summary of the evidence.", 100, 20, model)
            return Completion(json.dumps({"summary": "s", "claims": [{"text": "x", "evidence_ids": ["E99"]}]}),
                              100, 20, model)
        return out


def test_an_answer_that_is_not_json_is_asked_once_more_of_the_next_model_up(session):
    save(session, POOL)
    m = Picky("prose")
    out = gw(session, m).grounded("intelligence.plan", "q", EVIDENCE, tier="small")
    assert out["source"] == "llm"
    assert [c["model"] for c in m.calls] == ["gpt-4.1-nano", "gpt-4.1-mini"]
    by = {r.requested_model: r for r in rows(session)}
    assert by["gpt-4.1-nano"].status == "unparseable" and "retried on gpt-4.1-mini" in by["gpt-4.1-mini"].routing


def test_an_answer_the_evidence_check_empties_is_asked_once_more_of_the_next_model_up(session):
    save(session, POOL)
    m = Picky("uncited")
    out = gw(session, m).grounded("intelligence.plan", "q", EVIDENCE, tier="small")
    assert out["source"] == "llm" and out["claims"]
    assert [c["model"] for c in m.calls] == ["gpt-4.1-nano", "gpt-4.1-mini"]
    assert "no statement survived the evidence check" in routing(session, "gpt-4.1-mini")


def test_a_chosen_model_is_never_retried_on_another(session):
    save(session, {**POOL, "workflows": {"intelligence.plan": {"model": "gpt-4.1-nano"}}})
    m = Picky("prose")
    out = gw(session, m).grounded("intelligence.plan", "q", EVIDENCE, tier="small")
    assert out["source"] == "deterministic" and [c["model"] for c in m.calls] == ["gpt-4.1-nano"]


def test_the_top_of_the_pool_has_nowhere_to_retry(session):
    save(session, {"auto_models": ["gpt-4.1-nano"]})
    m = Picky("prose")
    out = gw(session, m).grounded("incident.summary", "q", EVIDENCE, tier="large")
    assert out["source"] == "deterministic" and len(m.calls) == 1


def test_the_default_pool_is_what_the_deployment_really_serves(session, monkeypatch):
    # built-in names are not a deployment: only the size defaults
    assert auto_pool(defaults(settings())) == ["gpt-4.1-mini", "gpt-4.1"]
    # one deployment serving everything: one model, whatever the work
    one = defaults(settings(llm_deployment="gpt-4.1-mini"))
    assert auto_pool(one) == ["gpt-4.1-mini"]
    assert rule_for(one, "intelligence.deep_analysis", "large", prompt_tokens=20_000)["model"] == "gpt-4.1-mini"
    # a short list in the settings: every model on it
    monkeypatch.setenv("SOC_LLM_MODELS", "gpt-4.1-nano,gpt-4.1-mini,gpt-4.1")
    assert set(auto_pool(defaults(settings()))) == {"gpt-4.1-nano", "gpt-4.1-mini", "gpt-4.1"}
    # a marketplace listing many models: only the defaults, unless the administrator names a pool
    many = defaults(settings(), catalogue=[f"vendor/model-{i}" for i in range(30)])
    assert many["auto_candidates"] == [] and len(auto_pool(many)) <= 2


def test_one_version_per_line_and_the_line_s_adopted_version_is_used():
    pol = defaults(settings(), catalogue=["GPT 6 Sol", "GPT 6.1 Sol", "GPT 6 Luna"])
    assert [n for n in auto_pool(pol) if "Sol" in n] == [next(n for n in auto_pool(pol) if "Sol" in n)]
    pol["adopted"] = {"gpt sol": "GPT 6.1 Sol"}
    pol["auto_models"] = ["GPT 6 Sol"]
    assert rule_for(pol, "incident.summary", "large")["model"] == "GPT 6.1 Sol"


def test_among_equally_capable_models_the_cheaper_comes_first():
    pol = {"models": [{"name": "alpha", "deployment": "alpha", "size": "large"},
                      {"name": "beta", "deployment": "beta", "size": "large"}],
           "default_models": {}, "auto_models": ["alpha", "beta"],
           "prices": {"alpha": {"input": 5, "output": 15}, "beta": {"input": 1, "output": 3}}}
    assert auto_ladder(pol, 3) == ["beta", "alpha"]


def test_the_settings_are_checked():
    assert validate({"auto_select": "yes"})
    assert validate({"auto_models": ["no-such-model"]}, ["gpt-4.1"])
    assert validate({"auto_models": "gpt-4.1"}, ["gpt-4.1"])
    assert not validate({"auto_select": False, "auto_models": ["gpt-4.1"]}, ["gpt-4.1"])


def test_the_usage_screen_shows_the_pool_the_choice_and_why(client):  # noqa: F811
    c, tok = client
    admin = tok(ADMIN.id, "admin")
    pol = c.get("/api/v1/admin/llm/policy", headers=admin).json()
    assert pol["policy"]["auto_select"] is True and pol["auto_pool"] == ["gpt-4.1-mini", "gpt-4.1"]
    body = {"policy": {**pol["policy"], "auto_models": ["gpt-4.1-nano", "gpt-4.1"]}, "note": "wider pool"}
    assert c.post("/api/v1/admin/llm/policy", headers=admin, json=body).status_code == 200
    assert c.get("/api/v1/admin/llm/policy", headers=admin).json()["auto_pool"] == ["gpt-4.1-nano", "gpt-4.1"]
    f = {x["workflow"]: x for x in c.get("/api/v1/admin/llm/usage", headers=admin).json()["features"]}
    assert f["intelligence.plan"]["auto"] and f["intelligence.plan"]["model"] == "gpt-4.1-nano"
    assert f["incident.summary"]["model"] == "gpt-4.1" and f["incident.summary"]["auto_why"].startswith("auto: ")
    assert c.post("/api/v1/admin/llm/policy", headers=admin,
                  json={"policy": {**body["policy"], "auto_select": False}, "note": "off"}).status_code == 200
    f = {x["workflow"]: x for x in c.get("/api/v1/admin/llm/usage", headers=admin).json()["features"]}
    assert not f["intelligence.plan"]["auto"] and f["intelligence.plan"]["model"] == "gpt-4.1-mini"


def test_policy_store_round_trip_keeps_the_pool_computed_not_stored(session):
    store = UsagePolicyStore(session, settings())
    store.save({"auto_models": ["gpt-4.1"], "auto_candidates": ["gpt-4.1-nano"]}, ADMIN, "t")
    assert "auto_candidates" not in store.active_row().document
    assert store.active()["auto_models"] == ["gpt-4.1"]


class LockProbe(Picky):
    """Like Picky, and on every call checks what another writer meets: is the database write-locked?"""

    def __init__(self, bad: str, path) -> None:
        super().__init__(bad)
        self.path, self.blocked = path, 0

    def complete(self, system, user, *, tier, max_tokens=None, model=None):
        import sqlite3

        other = sqlite3.connect(self.path, timeout=0.2)
        try:
            other.execute("BEGIN IMMEDIATE")
            other.execute("ROLLBACK")
        except sqlite3.OperationalError:
            self.blocked += 1
        finally:
            other.close()
        return super().complete(system, user, tier=tier, max_tokens=max_tokens, model=model)


def test_a_retry_never_runs_while_the_first_answer_holds_the_write_lock(tmp_path):
    """The first answer's log row was saved before the retry: on SQLite the second model call then ran inside a write
    transaction, and every other writer (requests, the scheduler's heartbeat) waited for the model (demo rehearsal)."""
    from soc_platform.core.db import Database

    path = tmp_path / "lock.db"
    db = Database(f"sqlite:///{path.as_posix()}")
    db.create_all()
    try:
        with db.session() as s:
            save(s, POOL)
            s.commit()
            for mode in ("prose", "uncited"):
                m = LockProbe(mode, path)
                out = gw(s, m).grounded("intelligence.plan", "q", EVIDENCE, tier="small")
                assert out["source"] == "llm" and len(m.calls) == 2
                assert m.blocked == 0, f"{mode}: a model call ran with the database write-locked"
                s.commit()
            assert {r.requested_model for r in s.query(LLMCall).all()} == {"gpt-4.1-nano", "gpt-4.1-mini"}
            assert s.query(LLMCall).count() == 4                  # every attempt is on record
    finally:
        db.engine.dispose()
