"""Dome Score baseline: the weights are fixed once, at the start, so the score stays comparable. Rules calculate (a
published, deterministic formula), the AI analyses and challenges (cited words, never a weight), people decide (one
lead fixes the first baseline; a re-baseline needs a reason and a second lead). Past scores are never rewritten: the
trend is recalculated from the stored pillar scores and the archive keeps them as reported."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from soc_platform.config import Settings
from soc_platform.connectors.registry import ConnectorRegistry
from soc_platform.core.audit import AuditLog
from soc_platform.core.auth import Principal, Role
from soc_platform.core.models import AuditRecord
from soc_platform.intelligence import dome_baseline as B
from soc_platform.intelligence.dome_score import DEFAULT_WEIGHTS, PILLARS, WeightStore, dome_score
from soc_platform.llm.gateway import Completion, LLMGateway, Provider
from soc_platform.tests.test_dome_score import _seed

LENA = Principal("lena@acme-demo.com", "Lena", frozenset({Role.LEAD}))
LEO = Principal("leo@acme-demo.com", "Leo", frozenset({Role.LEAD}))
ANALYST = Principal("al@acme-demo.com", "Al", frozenset({Role.ANALYST}))
SERVICE = Principal("svc", "svc", frozenset({Role.LEAD}), is_service=True)
VALID = {"identity": 20, "endpoint": 15, "vulnerability": 20, "cloud": 10, "email": 10, "response": 10,
         "detection": 10, "tool_health": 5}
OTHER = {**VALID, "email": 20, "cloud": 5, "tool_health": 5, "detection": 5}


def facts(**kw):
    """Facts as the formula reads them: every tool connected, a mid-size estate, enough cases."""
    f = {"tools": {k: [f"{k}-tool"] for k in B.FEEDS}, "hosts": 100, "people": 800, "kev_hosts": 10,
         "exposed_hosts": 20, "cloud_resources": 50, "cloud_resources_bad": 5, "cases_phishing": 30,
         "cases_incident": 10, "techniques": 200, "techniques_covered": 120, "coverage_pct": 55.0}
    f.update(kw)
    f["evidence"] = B._evidence(f)
    return f


@pytest.fixture()
def reg():
    return ConnectorRegistry.from_file()


# =============================================================================== rules: the formula
@pytest.mark.parametrize("raw", [
    {k: 0.0 for k in PILLARS},                                         # nothing at all: an even split
    {k: (1000.0 if k == "email" else 0.0) for k in PILLARS},           # one pillar would take everything
    {k: (0.0 if k in B.FEEDS else 10.0) for k in PILLARS},             # no tool feeds five pillars
    {k: float(i * i + 1) for i, k in enumerate(PILLARS)},
    {k: 12.5 for k in PILLARS},
    {**{k: 3.0 for k in PILLARS}, "identity": 97.0, "endpoint": 96.0},
])
def test_weights_are_whole_numbers_each_within_the_limits_and_together_exactly_100(raw):
    w = B._allocate(raw)
    assert set(w) == set(PILLARS) and sum(w.values()) == B.TOTAL
    assert all(isinstance(v, int) and B.MIN_WEIGHT <= v <= B.MAX_WEIGHT for v in w.values())
    assert w == B._allocate(dict(raw))                                   # same inputs, same weights
    assert not B.validate(w)


def test_the_same_facts_and_answers_always_give_the_same_weights_with_their_reasons():
    prof = {"industry": "finance", "concerns": ["fraud", "ransomware"]}
    a, b = B.suggest(facts(), prof), B.suggest(facts(), dict(prof))
    assert a["weights"] == b["weights"] and not B.validate(a["weights"])
    assert a["formula_version"] == B.FORMULA_VERSION
    for k in PILLARS:                       # every pillar says why, starting from the default weight
        assert a["reasons"][k][0]["points"] == DEFAULT_WEIGHTS[k]
    assert any("known-exploited" in r["text"] and r["evidence_ids"] == ["X2"] for r in a["reasons"]["vulnerability"])
    assert any("setup answer" in r["text"] and "fraud" in r["text"] for r in a["reasons"]["email"])


def test_a_pillar_no_connected_tool_feeds_gets_the_minimum_whatever_else_applies():
    f = facts(tools={**{k: [f"{k}-tool"] for k in B.FEEDS}, "cloud": []})
    w = B.suggest(f, {"hosting": "mostly_cloud", "industry": "technology"})["weights"]
    assert w["cloud"] == B.MIN_WEIGHT
    assert B.suggest(f, {})["reasons"]["cloud"][0]["evidence_ids"] == ["T-cloud"]


def test_where_incidents_happen_counts_only_with_enough_cases():
    few = B.suggest(facts(cases_phishing=4, cases_incident=2), {})
    assert any("left out" in n for n in few["notes"])
    assert not any(r["evidence_ids"] == ["X5"] for rs in few["reasons"].values() for r in rs)
    many = B.suggest(facts(cases_phishing=90, cases_incident=10), {})
    assert many["weights"]["email"] > few["weights"]["email"]           # mostly phishing: email counts more


def test_each_setup_answer_adds_only_its_published_points():
    base = B.suggest(facts(), {})["raw_points"]
    ransomware = B.suggest(facts(), {"concerns": ["ransomware"]})["raw_points"]
    assert {k: round(ransomware[k] - base[k], 2) for k in PILLARS if ransomware[k] != base[k]} == \
        B.PROFILE_POINTS[("concerns", "ransomware")]


@pytest.mark.parametrize("bad", [{"industry": "banking"}, {"concerns": "fraud"}, {"nope": "x"},
                                 {"concerns": ["fraud", "ransomware", "data_theft", "availability"]},
                                 {"hosting": ["hybrid"]}, {"concerns": ["fraud", 3]}])
def test_setup_answers_outside_the_fixed_choices_are_refused(bad):
    with pytest.raises(ValueError):
        B.clean_profile(bad)


@pytest.mark.parametrize("bad", [{**VALID, "email": 11}, {**VALID, "tool_health": 4, "email": 11},
                                 {**VALID, "identity": 31, "endpoint": 4}, {k: v for k, v in VALID.items() if k != "cloud"},
                                 {**VALID, "physical": 5}, {**VALID, "email": 10.0}, {**VALID, "email": True}, []])
def test_a_baselines_weights_must_cover_every_pillar_within_5_to_30_and_add_to_100(bad):
    assert B.validate(bad)


# =============================================================================== AI: words, never a weight
class Model(Provider):
    """Answers like a model that also tries to choose figures: a value for a weight, an invented count, an uncited
    statement, a pillar that does not exist. Records what it was asked."""

    name = "fake"

    def __init__(self):
        self.asked: list[str] = []

    def complete(self, system, user, *, tier, max_tokens=None):
        self.asked.append(user)
        if "QUESTIONS:" in user:
            body = {"answers": {"industry": "banking", "hosting": "hybrid", "concerns": ["fraud", "espionage"],
                                "regulated_data": True, "size": "over_5000"},
                    "reasons": {"hosting": "they mention both data centres and cloud"}}
        elif "re-baseline" in user:
            body = {"summary": "Email gains influence. Set Email to 40 instead.",
                    "claims": [{"text": "Email moves from 10 to 20", "kind": "fact", "evidence_ids": ["C-email"]}]}
        elif "A security lead asks" in user:
            body = {"summary": "Email counts because of the phishing cases. Lower Cloud to 5.",
                    "claims": [{"text": "30 phishing and 10 incident cases", "kind": "fact", "evidence_ids": ["X5"]}]}
        else:
            body = {"summary": "The weights follow the evidence. Raise Email to 25 to be safe.",
                    "claims": [{"text": "30 phishing and 10 incident cases", "kind": "fact", "evidence_ids": ["X5"]},
                               {"text": "Increase Identity to 30", "kind": "inference", "evidence_ids": ["X5"]}],
                    "tensions": [
                        {"pillar": "email", "text": "Email may count too little given the phishing cases.",
                         "evidence_ids": ["X5"]},
                        {"pillar": "email", "text": "Bump Email to 25.", "evidence_ids": ["X5"]},
                        {"pillar": "vulnerability", "text": "77 hosts are exposed to the internet.",
                         "evidence_ids": ["X3"]},
                        {"pillar": "cloud", "text": "Cloud matters a lot.", "evidence_ids": ["Z9"]},
                        {"pillar": "physical", "text": "Doors are open.", "evidence_ids": ["X1"]},
                        {"pillar": ["email"], "text": "A list where a word belongs.", "evidence_ids": ["X5"]}]}
        return Completion(json.dumps(body), 300, 120, "fake-1")


def gateway(session, model=None):
    return LLMGateway(session, Settings(llm_provider="fake", llm_monthly_token_budget=1_000_000),
                      provider=model or Model(), actor=LENA)


def test_the_ai_tensions_are_cited_words_and_any_value_or_invented_figure_is_dropped(session):
    f = facts()
    sug = B.suggest(f, {})
    out = B.review(gateway(session), VALID, f, sug, "manual")
    ai = [t for t in out["tensions"] if t["by"] == "ai"]
    assert ai == [{"pillar": "email", "text": "Email may count too little given the phishing cases.",
                   "evidence_ids": ["X5"], "by": "ai"}]
    assert out["source"] == "llm" and "25" not in out["summary"] and "Raise" not in out["summary"]
    assert [c["text"] for c in out["claims"]] == ["30 phishing and 10 incident cases"]
    assert all(e["id"] for e in out["evidence"])


def test_the_model_never_changes_a_weight_or_the_suggestion(session):
    f = facts()
    off = B.suggest(f, {"concerns": ["fraud"]})
    B.review(gateway(session), VALID, f, off, "autonomous")
    B.answer(gateway(session), "Why is Cloud low?", VALID, f, off, "autonomous")
    assert B.suggest(f, {"concerns": ["fraud"]}) == off              # the formula never reads the model
    assert WeightStore(session).active() == DEFAULT_WEIGHTS           # and nothing was saved


def test_answers_to_a_leads_question_come_from_the_evidence_and_propose_no_value(session):
    f = facts()
    out = B.answer(gateway(session), "Why does Email count?", VALID, f, B.suggest(f, {}), "manual")
    assert out["source"] == "llm" and "Lower" not in out["summary"] and out["claims"]
    plain = B.answer(None, "Why is cloud weighted like that?", VALID, f, B.suggest(f, {}), "manual")
    assert plain["source"] == "deterministic" and plain["claims"][0]["text"].startswith("Cloud posture is weighted 10")


def test_the_model_drafts_setup_answers_and_only_the_fixed_choices_survive(session):
    out = B.draft_profile(gateway(session), "We are a bank with two data centres and a cloud estate.", facts())
    assert out["source"] == "llm"
    assert out["answers"] == {"hosting": "hybrid", "concerns": ["fraud"], "size": "over_5000"}   # bad words dropped
    assert B.clean_profile(out["answers"]) == out["answers"]
    plain = B.draft_profile(None, "anything", facts(cloud_resources=0, people=120))
    assert plain["source"] == "platform" and plain["answers"] == {"hosting": "mostly_on_premises", "size": "under_500"}


def test_without_a_model_the_analysis_reads_like_the_platform_wrote_it():
    f = facts()
    out = B.review(None, VALID, f, B.suggest(f, {}), "manual")
    assert out["source"] == "deterministic" and out["summary"].startswith("The weights put most emphasis on")
    assert "evidence item" not in out["summary"] and out["claims"]


def test_the_code_flags_its_own_tensions_between_weights_and_facts():
    f = facts(tools={**{k: [f"{k}-tool"] for k in B.FEEDS}, "cloud": []}, cases_phishing=60, cases_incident=10,
              coverage_pct=30.0)
    w = {**VALID, "email": 10, "vulnerability": 10, "detection": 10, "endpoint": 5, "identity": 30}
    got = {(t["pillar"], t["by"]) for t in B.rule_tensions(w, f)}
    assert {("endpoint", "rule"), ("cloud", "rule"), ("email", "rule"), ("vulnerability", "rule"),
            ("detection", "rule")} <= got
    assert not B.rule_tensions(B.suggest(facts(kev_hosts=0, cases_phishing=5), {})["weights"],
                               facts(kev_hosts=0, cases_phishing=5))


# =============================================================================== people: fix, lock, re-baseline
def test_one_lead_fixes_the_first_baseline_and_the_weights_are_then_locked(session):
    st = B.BaselineStore(session)
    for who in (ANALYST, SERVICE):
        with pytest.raises(PermissionError):
            st.fix_initial(who, mode="manual", weights=VALID, profile={}, note="", f=facts())
    with pytest.raises(ValueError):
        st.fix_initial(LENA, mode="manual", weights={**VALID, "email": 11}, profile={}, note="", f=facts())
    with pytest.raises(ValueError):
        st.fix_initial(LENA, mode="guess", weights=VALID, profile={}, note="", f=facts())
    base = st.fix_initial(LENA, mode="manual", weights=VALID, profile={}, note="our view", f=facts())
    assert base["version"] == 1 and base["approved_by"] == "lena@acme-demo.com" and base["suggested"] is None
    assert WeightStore(session).active() == VALID
    with pytest.raises(B.BaselineConflict):                          # locked: no second "first" baseline
        st.fix_initial(LEO, mode="manual", weights=OTHER, profile={}, note="", f=facts())
    with pytest.raises(B.BaselineConflict):                          # and no direct write either
        WeightStore(session).save(OTHER, LEO, "sneaky")
    rec = session.query(AuditRecord).filter(AuditRecord.event_type == "dome_score.baseline_fixed").one()
    assert rec.payload["mode"] == "manual" and rec.payload["weights"] == VALID
    assert AuditLog(session).verify()["ok"]


def test_autonomous_mode_records_the_formulas_suggestion_recomputed_and_every_change_the_lead_made(session):
    f, prof = facts(), {"concerns": ["fraud"]}
    sug = B.suggest(f, prof)["weights"]
    chosen = dict(sug)
    give, take = max(PILLARS, key=lambda k: (sug[k] < B.MAX_WEIGHT, -sug[k])), \
        max(PILLARS, key=lambda k: (sug[k] > B.MIN_WEIGHT, sug[k]))
    chosen[give] += 1
    chosen[take] -= 1
    base = B.BaselineStore(session).fix_initial(LENA, mode="autonomous", weights=chosen, profile=prof, note="",
                                                f=f)
    assert base["suggested"] == sug and base["inputs"]["profile"] == prof
    assert base["inputs"]["human_changes"] == {give: {"suggested": sug[give], "chosen": chosen[give]},
                                               take: {"suggested": sug[take], "chosen": chosen[take]}}
    assert base["inputs"]["formula_version"] == B.FORMULA_VERSION and "evidence" not in base["inputs"]["facts"]


def test_the_review_the_lead_read_is_kept_with_the_baseline(session):
    f = facts()
    st = B.BaselineStore(session)
    out = B.review(None, VALID, f, B.suggest(f, {}), "manual")
    rid = st.record_analysis("review", LENA, out, weights=VALID)
    base = st.fix_initial(LENA, mode="manual", weights=VALID, profile={}, note="", f=f, analysis_id=rid)
    assert base["analysis"]["id"] == rid and base["analysis"]["of_these_weights"] is True
    assert base["analysis"]["summary"] == out["summary"] and "evidence" not in base["analysis"]


def test_a_rebaseline_needs_a_reason_and_a_second_lead(session):
    st = B.BaselineStore(session)
    with pytest.raises(B.BaselineConflict):                          # nothing fixed yet
        st.propose(LENA, mode="manual", weights=OTHER, profile={}, note="why", f=facts(), impact={})
    st.fix_initial(LENA, mode="manual", weights=VALID, profile={}, note="", f=facts())
    with pytest.raises(ValueError):
        st.propose(LENA, mode="manual", weights=OTHER, profile={}, note="  ", f=facts(), impact={})
    with pytest.raises(ValueError):
        st.propose(LENA, mode="manual", weights=VALID, profile={}, note="same", f=facts(), impact={})
    prop = st.propose(LENA, mode="manual", weights=OTHER, profile={}, note="moved to the cloud", f=facts(),
                      impact={"summary": "x", "evidence": [{"id": "C1"}]})
    assert prop["status"] == "proposed" and prop["inputs"]["from_version"] == 1 and "evidence" not in prop["analysis"]
    with pytest.raises(B.BaselineConflict):                          # one at a time
        st.propose(LEO, mode="manual", weights=OTHER, profile={}, note="again", f=facts(), impact={})
    shouty = Principal("LENA@ACME-DEMO.COM", "Lena", frozenset({Role.LEAD}))
    for who in (LENA, shouty):                                       # the proposer cannot approve, in any case
        with pytest.raises(PermissionError):
            st.decide(who, prop["id"], approve=True)
    with pytest.raises(PermissionError):
        st.decide(ANALYST, prop["id"], approve=True)
    assert WeightStore(session).active() == VALID                    # nothing changed while it waits
    out = st.decide(LEO, prop["id"], approve=True, note="agreed")
    assert out["baseline"]["version"] == 2 and out["baseline"]["kind"] == "rebaseline"
    assert out["baseline"]["proposed_by"] == "lena@acme-demo.com" and out["baseline"]["approved_by"] == "leo@acme-demo.com"
    assert WeightStore(session).active() == OTHER and st.current()["version"] == 2
    with pytest.raises(B.BaselineConflict):                          # decided exactly once
        st.decide(LEO, prop["id"], approve=False)
    events = [r.event_type for r in session.query(AuditRecord).order_by(AuditRecord.seq)]
    assert events[-3:] == ["dome_score.rebaseline_proposed", "dome_score.weights_changed",
                           "dome_score.rebaseline_approved"]


def test_the_proposer_may_withdraw_a_rebaseline_and_nothing_changes(session):
    st = B.BaselineStore(session)
    st.fix_initial(LENA, mode="manual", weights=VALID, profile={}, note="", f=facts())
    prop = st.propose(LENA, mode="manual", weights=OTHER, profile={}, note="try", f=facts(), impact={})
    out = st.decide(LENA, prop["id"], approve=False, note="withdrawn")
    assert out["proposal"]["status"] == "rejected" and out["baseline"] is None
    assert WeightStore(session).active() == VALID and st.open_proposal() is None and st.current()["version"] == 1


# =============================================================================== history: trend and archive
def _snap(session, monkeypatch, day):
    from soc_platform.api.executive import snapshot
    from soc_platform.domains.vulnerability.service import VulnerabilityService

    monkeypatch.setenv("SOC_CLOCK_FREEZE", datetime(2026, 12, day, 12, 0, tzinfo=UTC).isoformat())
    reg = ConnectorRegistry.all_fake()
    return snapshot(session, reg, VulnerabilityService(session, reg))


def test_a_rebaseline_never_rewrites_the_archive_and_the_trend_is_recalculated(session, monkeypatch):
    from soc_platform.api.executive import PostureSnapshot

    _seed(session)
    st = B.BaselineStore(session)
    st.fix_initial(LENA, mode="manual", weights=VALID, profile={}, note="", f=facts())
    first = _snap(session, monkeypatch, 1)["figures"]
    assert first["dome_baseline"] == 1 and first["dome_weights"] == VALID and set(first["dome_pillars"]) == set(PILLARS)
    before = {r.day: json.dumps(r.figures, sort_keys=True) for r in session.query(PostureSnapshot)}
    prop = st.propose(LENA, mode="manual", weights=OTHER, profile={}, note="cloud move", f=facts(), impact={})
    st.decide(LEO, prop["id"], approve=True)
    assert {r.day: json.dumps(r.figures, sort_keys=True) for r in session.query(PostureSnapshot)} == before
    _snap(session, monkeypatch, 2)
    h = B.history(session)
    assert [a["baseline"] for a in h["archive"]] == [1, 2] and h["archive"][0]["score"] == first["dome_score"]
    assert h["trend"][0]["score"] == B.restate(first, OTHER) and h["trend"][0]["restated"]
    reg = ConnectorRegistry.all_fake()
    assert h["trend"][1]["score"] == dome_score(session, reg)["score"] == h["archive"][1]["score"]
    assert [x["version"] for x in h["rebaselines"]] == [1, 2] and h["note"] is None


def test_days_recorded_before_pillar_scores_were_kept_stay_in_the_archive_but_are_not_recalculated(session):
    from soc_platform.api.executive import PostureSnapshot

    session.add(PostureSnapshot(day="2026-11-01", figures={"dome_score": 64}))
    session.flush()
    h = B.history(session)
    assert h["archive"] == [{"day": "2026-11-01", "score": 64, "baseline": None, "weights": None}]
    assert h["trend"] == [{"day": "2026-11-01", "score": None, "restated": False}] and "1 day(s)" in h["note"]


def test_the_executive_comparison_uses_the_recalculated_score_so_a_rebaseline_is_no_jump(session, monkeypatch):
    from soc_platform.api.executive import _snapshot_on_or_before

    _seed(session)
    st = B.BaselineStore(session)
    st.fix_initial(LENA, mode="manual", weights=VALID, profile={}, note="", f=facts())
    fig = _snap(session, monkeypatch, 1)["figures"]
    prop = st.propose(LENA, mode="manual", weights=OTHER, profile={}, note="cloud move", f=facts(), impact={})
    st.decide(LEO, prop["id"], approve=True)
    then = _snapshot_on_or_before(session, datetime(2026, 12, 1, 23, 0, tzinfo=UTC))
    assert then["dome_score"] == B.restate(fig, OTHER) == dome_score(session, ConnectorRegistry.all_fake(), OTHER)["score"]


def test_the_impact_analysis_compares_the_recalculated_history_under_both_weights(session, monkeypatch):
    _seed(session)
    B.BaselineStore(session).fix_initial(LENA, mode="manual", weights=VALID, profile={}, note="", f=facts())
    fig = _snap(session, monkeypatch, 1)["figures"]
    out = B.impact(None, session, VALID, OTHER, facts())
    assert out["source"] == "deterministic" and out["summary"].startswith("More weight on Email")
    h2 = next(e for e in out["evidence"] if e["id"] == "H2")["claim"]
    assert f"{B.restate(fig, VALID)} under the current weights, {B.restate(fig, OTHER)} under the proposed" in h2
    ai = B.impact(gateway(session), session, VALID, OTHER, facts())
    assert ai["source"] == "llm" and "40" not in ai["summary"]


# =============================================================================== the API
@pytest.fixture()
def client(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from soc_platform.api import app as appmod
    from soc_platform.config import get_settings
    from soc_platform.core import db as dbm
    from soc_platform.core.auth import issue_dev_token

    secret = "dome-baseline-secret-0123456789abcdef"
    for k, v in {"SOC_AUTH_MODE": "dev", "SOC_DEV_JWT_SECRET": secret, "SOC_ORG_DOMAINS": "acme-demo.com",
                 "SOC_DATABASE_URL": f"sqlite:///{(tmp_path / 'b.db').as_posix()}", "SOC_EMBEDDED_SCHEDULER": "0",
                 "SOC_LLM_PROVIDER": "none"}.items():
        monkeypatch.setenv(k, v)
    get_settings.cache_clear()
    dbm._default = None
    appmod.registry.cache_clear()
    dbm.get_database().create_all()
    tok = lambda u, r, d="": {"Authorization": "Bearer " + issue_dev_token(secret, u, [r], domains=[d] if d else None)}
    with TestClient(appmod.app) as c:
        yield c, tok
    get_settings.cache_clear()
    dbm._default = None
    appmod.registry.cache_clear()


def test_the_api_runs_the_autonomous_flow_and_people_decide(client):
    c, tok = client
    lena, leo, analyst, ciso = (tok("lena@acme-demo.com", "lead"), tok("leo@acme-demo.com", "lead"),
                                tok("al@acme-demo.com", "analyst"), tok("cleo@acme-demo.com", "ciso"))
    g = c.get("/api/v1/dome-score/baseline", headers=ciso).json()
    assert g["baseline"] is None and g["limits"] == {"min": 5, "max": 30, "total": 100} and "concerns" in g["questions"]
    assert c.get("/api/v1/dome-score", headers=ciso).json()["locked"] is False
    # drafting, the review and questions are a lead's work (and cost model tokens)
    for url, body in (("/api/v1/dome-score/profile/draft", {"description": "a bank"}),
                      ("/api/v1/dome-score/review", {"mode": "manual", "weights": VALID}),
                      ("/api/v1/dome-score/ask", {"mode": "manual", "weights": VALID, "question": "why?"}),
                      ("/api/v1/dome-score/baseline", {"mode": "manual", "weights": VALID})):
        assert c.post(url, headers=analyst, json=body).status_code == 403, url
        assert c.post(url, headers=ciso, json=body).status_code == 403, url
    draft = c.post("/api/v1/dome-score/profile/draft", headers=lena, json={"description": "a bank"}).json()
    assert draft["source"] == "platform"                              # no model configured: the platform drafts
    sug = c.post("/api/v1/dome-score/suggest", headers=ciso, json={"profile": {"concerns": ["fraud"]}}).json()
    assert not B.validate(sug["weights"]) and sug["facts"] and sug["profile"] == {"concerns": ["fraud"]}
    assert c.post("/api/v1/dome-score/suggest", headers=lena, json={"profile": {"concerns": "fraud"}}).status_code == 400
    assert c.post("/api/v1/dome-score/review", headers=lena,
                  json={"mode": "manual", "weights": {**VALID, "email": 11}}).status_code == 400
    rev = c.post("/api/v1/dome-score/review", headers=lena,
                 json={"mode": "autonomous", "weights": sug["weights"], "profile": {"concerns": ["fraud"]}}).json()
    assert rev["source"] == "deterministic" and rev["id"] and "tensions" in rev
    ans = c.post("/api/v1/dome-score/ask", headers=lena, json={"mode": "autonomous", "weights": sug["weights"],
                                                                "question": "Why does email count?"}).json()
    assert ans["claims"] and ans["id"]
    fixed = c.post("/api/v1/dome-score/baseline", headers=lena,
                   json={"mode": "autonomous", "weights": sug["weights"], "profile": {"concerns": ["fraud"]},
                         "note": "first", "review_id": rev["id"]}).json()
    assert fixed["baseline"]["suggested"] == sug["weights"] and fixed["score"]["locked"]
    assert fixed["baseline"]["analysis"]["id"] == rev["id"]
    for url, body in (("/api/v1/dome-score/baseline", {"mode": "manual", "weights": VALID}),):
        assert c.post(url, headers=leo, json=body).status_code == 409
    assert c.put("/api/v1/dome-score/weights", headers=leo, json={"weights": VALID}).status_code == 409
    # a re-baseline: a reason, then a different lead
    new = OTHER if OTHER != sug["weights"] else VALID
    assert c.post("/api/v1/dome-score/rebaseline", headers=lena, json={"mode": "manual", "weights": new}).status_code == 400
    prop = c.post("/api/v1/dome-score/rebaseline", headers=lena,
                  json={"mode": "manual", "weights": new, "note": "moved to the cloud"}).json()
    assert prop["status"] == "proposed" and prop["analysis"]["summary"]
    assert c.post("/api/v1/dome-score/rebaseline", headers=leo,
                  json={"mode": "manual", "weights": VALID, "note": "x"}).status_code == 409
    assert c.post(f"/api/v1/dome-score/rebaseline/{prop['id']}/approve", headers=lena, json={}).status_code == 403
    assert c.post(f"/api/v1/dome-score/rebaseline/{prop['id']}/approve", headers=ciso, json={}).status_code == 403
    ok = c.post(f"/api/v1/dome-score/rebaseline/{prop['id']}/approve", headers=leo, json={"note": "agreed"})
    assert ok.status_code == 200 and ok.json()["baseline"]["version"] == 2
    assert c.post(f"/api/v1/dome-score/rebaseline/{prop['id']}/approve", headers=leo, json={}).status_code == 409
    assert c.post("/api/v1/dome-score/rebaseline/nope/approve", headers=leo, json={}).status_code == 404
    after = c.get("/api/v1/dome-score", headers=ciso).json()
    assert after["weights"] == new and after["baseline"]["version"] == 2
    h = c.get("/api/v1/dome-score/history", headers=ciso).json()
    assert {"versions", "trend", "archive", "rebaselines"} <= set(h) and [x["version"] for x in h["rebaselines"]] == [1, 2]
    assert len(c.get("/api/v1/dome-score/baseline", headers=ciso).json()["versions"]) == 2
