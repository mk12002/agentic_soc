"""Dome Score baseline: the pillar weights are fixed once, at the start, so the score stays comparable over time.

A joint effort with fixed roles - rules calculate, the AI analyses and challenges, people decide:

* **Manual** mode: a lead sets the eight weights with sliders.
* **Autonomous** mode: the platform suggests them from a published formula over what it knows about the organisation
  (which tools feed each pillar, the estate's exposure, ATT&CK blind spots, the mix of cases, and setup answers a lead
  confirmed). The AI may draft the setup answers from the lead's own description; they count only once the lead
  confirms them, and only the fixed choices are kept.
* In both modes the AI reviews the weights against the evidence - why they are reasonable, and the tensions it sees -
  and answers the lead's questions. It never writes a weight: its tensions are words, every statement must cite the
  evidence, and a statement with a figure the evidence does not hold (or that proposes a value) is dropped. Code
  checks flag their own tensions too. With no model the platform writes the same analysis from the figures.
* One lead approves the first baseline; the weights are then locked. A re-baseline needs a reason, one lead to propose
  it and a different lead to approve it.

Past scores are never rewritten. The daily posture snapshot keeps the score as reported, each pillar's score and the
baseline in force; the trend shows the history recalculated under the current weights (pure arithmetic over the
stored pillar scores), and the archive shows it as reported at the time.
"""

from __future__ import annotations

import copy
import re
from collections import Counter
from datetime import timedelta
from typing import Any

from sqlalchemy import JSON, Integer, String, select, update
from sqlalchemy.orm import Mapped, Session, mapped_column

from soc_platform.core.db import Base, BoundedText, UTCDateTime
from soc_platform.core.models import Case, Entity, new_id, utcnow
from soc_platform.intelligence.dome_score import DEFAULT_WEIGHTS, PILLARS, WeightStore, combine

MIN_WEIGHT, MAX_WEIGHT, TOTAL = 5, 30, 100
FORMULA_VERSION = 1
MODES = ("manual", "autonomous")
CASE_WINDOW_DAYS = 90
MIN_CASES_FOR_MIX = 10          # fewer cases than this say nothing about where incidents happen
MAX_CONCERNS = 3

# The setup questions: key -> (question, choices, several allowed)
PROFILE: dict[str, tuple[str, tuple[str, ...], bool]] = {
    "industry": ("Industry", ("finance", "healthcare", "retail", "manufacturing", "technology", "public_sector",
                              "energy", "logistics", "other"), False),
    "hosting": ("Where most systems run", ("mostly_cloud", "hybrid", "mostly_on_premises"), False),
    "concerns": (f"Main concerns (up to {MAX_CONCERNS})",
                 ("fraud", "ransomware", "data_theft", "account_takeover", "availability"), True),
    "regulated_data": ("Holds regulated personal or payment data", ("yes", "no"), False),
    "size": ("Number of staff", ("under_500", "500_to_5000", "over_5000"), False),
}
# Fixed points an answer adds to a pillar before the weights are scaled to 100 (published; never from the model)
PROFILE_POINTS: dict[tuple[str, str], dict[str, int]] = {
    ("industry", "finance"): {"email": 3, "identity": 3},
    ("industry", "healthcare"): {"endpoint": 3, "vulnerability": 2, "response": 1},
    ("industry", "retail"): {"email": 2, "cloud": 2, "identity": 1},
    ("industry", "manufacturing"): {"endpoint": 3, "tool_health": 2},
    ("industry", "technology"): {"cloud": 3, "vulnerability": 2},
    ("industry", "public_sector"): {"identity": 2, "detection": 2},
    ("industry", "energy"): {"endpoint": 2, "detection": 2, "tool_health": 2},
    ("industry", "logistics"): {"email": 3, "endpoint": 1},
    ("hosting", "mostly_cloud"): {"cloud": 6},
    ("hosting", "hybrid"): {"cloud": 3},
    ("hosting", "mostly_on_premises"): {"cloud": -4, "endpoint": 3},
    ("concerns", "fraud"): {"email": 4, "identity": 2},
    ("concerns", "ransomware"): {"endpoint": 4, "vulnerability": 3, "response": 2},
    ("concerns", "data_theft"): {"identity": 3, "cloud": 2, "detection": 2},
    ("concerns", "account_takeover"): {"identity": 4, "email": 2},
    ("concerns", "availability"): {"tool_health": 3, "response": 2, "vulnerability": 1},
    ("regulated_data", "yes"): {"identity": 2, "detection": 2, "cloud": 1},
    ("size", "500_to_5000"): {"detection": 1},
    ("size", "over_5000"): {"detection": 2, "tool_health": 2},
}
# Pillars measured from a tool's records: with no connected tool of these categories the pillar has no data, so it
# gets the minimum weight. Response, detection coverage and tool health are the platform's own measures.
FEEDS: dict[str, tuple[str, ...]] = {"identity": ("identity", "pam"), "endpoint": ("edr",),
                                     "vulnerability": ("vuln", "edr"), "cloud": ("cloud",), "email": ("email",)}
# A statement proposing a value ("raise it to 20", "set Email at 15") is the model choosing a figure: dropped
_PROPOSES_VALUE = re.compile(r"\b(set|raise|lower|increase|decrease|reduce|cut|make|change|move|bump)\b[^.]{0,60}?"
                             r"\b(to|at|by)\s+\d", re.IGNORECASE)


class BaselineConflict(ValueError):
    """The request contradicts the baseline's state (already fixed, not fixed yet, a proposal already open)."""


class DomeBaseline(Base):
    """One fixed set of weights; the newest version is in force. Never updated or deleted."""

    __tablename__ = "dome_score_baselines"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    version: Mapped[int] = mapped_column(Integer, unique=True)
    kind: Mapped[str] = mapped_column(String(16))                     # initial | rebaseline
    mode: Mapped[str] = mapped_column(String(16))                     # manual | autonomous
    weights: Mapped[dict[str, Any]] = mapped_column(JSON)
    suggested: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    inputs: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)     # profile, facts, formula, reasons
    analysis: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    note: Mapped[str] = mapped_column(BoundedText(2000), default="")
    proposed_by: Mapped[str] = mapped_column(String(256))
    approved_by: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[Any] = mapped_column(UTCDateTime(), default=utcnow)


class DomeRebaseline(Base):
    """A proposed re-baseline: one lead proposes with a reason, a different lead approves or rejects."""

    __tablename__ = "dome_score_rebaselines"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    status: Mapped[str] = mapped_column(String(16), default="proposed", index=True)   # proposed|approved|rejected
    mode: Mapped[str] = mapped_column(String(16))
    weights: Mapped[dict[str, Any]] = mapped_column(JSON)
    suggested: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    inputs: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    analysis: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)      # the impact analysis
    note: Mapped[str] = mapped_column(BoundedText(2000), default="")
    proposed_by: Mapped[str] = mapped_column(String(256))
    decided_by: Mapped[str | None] = mapped_column(String(256), nullable=True)
    decision_note: Mapped[str] = mapped_column(BoundedText(2000), default="")
    created_at: Mapped[Any] = mapped_column(UTCDateTime(), default=utcnow)
    decided_at: Mapped[Any] = mapped_column(UTCDateTime(), nullable=True)


class DomeAnalysis(Base):
    """What the analysis said (review, answer, impact, profile draft), kept so a baseline records what the lead read."""

    __tablename__ = "dome_score_analyses"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    kind: Mapped[str] = mapped_column(String(16))                     # review | qa | impact | profile
    weights: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    question: Mapped[str] = mapped_column(BoundedText(2000), default="")
    output: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_by: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[Any] = mapped_column(UTCDateTime(), default=utcnow)


# ----------------------------------------------------------------------------------------------- validation
def validate(weights: Any) -> list[str]:
    """A baseline's weights: a whole number for every pillar, each MIN-MAX, together exactly TOTAL."""
    if not isinstance(weights, dict):
        return ["weights must be an object: pillar -> whole number"]
    out = [f"{k}: unknown pillar ({', '.join(PILLARS)})" for k in weights if k not in PILLARS]
    out += [f"{k}: missing - every pillar needs a weight" for k in PILLARS if k not in weights]
    for k, v in weights.items():
        if k in PILLARS and (isinstance(v, bool) or not isinstance(v, int) or not MIN_WEIGHT <= v <= MAX_WEIGHT):
            out.append(f"{k}: a whole number from {MIN_WEIGHT} to {MAX_WEIGHT}")
    if not out and sum(weights.values()) != TOTAL:
        out.append(f"the weights add up to {sum(weights.values())}; together they must be exactly {TOTAL}")
    return out


def clean_profile(profile: Any) -> dict[str, Any]:
    """The confirmed setup answers, checked against the fixed choices (ValueError names every problem)."""
    if profile in (None, {}):
        return {}
    if not isinstance(profile, dict):
        raise TypeError("profile must be an object: question -> answer")
    out: dict[str, Any] = {}
    problems = []
    for k, v in profile.items():
        if k not in PROFILE:
            problems.append(f"{k}: unknown question ({', '.join(PROFILE)})")
            continue
        _, choices, multi = PROFILE[k]
        if v in (None, "", []):
            continue
        if multi:
            vals = v if isinstance(v, list) else None
            if vals is None or any(not isinstance(x, str) or x not in choices for x in vals):
                problems.append(f"{k}: a list of {', '.join(choices)}")
            elif len(set(vals)) > MAX_CONCERNS:
                problems.append(f"{k}: at most {MAX_CONCERNS}")
            else:
                out[k] = sorted(set(vals), key=choices.index)
        elif not isinstance(v, str) or v not in choices:
            problems.append(f"{k}: one of {', '.join(choices)}")
        else:
            out[k] = v
    if problems:
        raise ValueError("; ".join(problems))
    return out


def _is_lead(by: Any) -> None:
    from soc_platform.core.auth import Perm

    # how the headline figure is weighted is a person's decision: never a service key or an agent
    if by is None or by.is_service or by.is_agent or not by.can(Perm.APPROVE_POLICY):
        raise PermissionError("a lead (approve_policy) fixes the Dome Score weights")


# ----------------------------------------------------------------------------------------------- the facts
def _connected(registry: Any) -> dict[str, list[str]]:
    from soc_platform.connectors.registry import tools_in_category

    enabled = set(registry.enabled_names())
    return {k: sorted(n for c in cats for n in tools_in_category(c) if n in enabled) for k, cats in FEEDS.items()}


def facts(s: Session, registry: Any) -> dict[str, Any]:
    """What the formula reads, each with an evidence id the analysis cites. Computed in code from the records."""
    from soc_platform.domains.vulnerability.models import CloudMisconfiguration, ConsolidatedFinding, VulnIntel
    from soc_platform.intelligence.attack_coverage import coverage
    from soc_platform.intelligence.dome_score import OPEN_FINDING, OPEN_MISCONFIG

    tools = _connected(registry)
    hosts = len(s.execute(select(Entity.id).where(Entity.kind == "asset")).scalars().all())
    people = len(s.execute(select(Entity.id).where(Entity.kind == "identity")).scalars().all())
    open_f = s.execute(select(ConsolidatedFinding.asset_id, ConsolidatedFinding.cve, ConsolidatedFinding.internet_exposed)
                       .where(ConsolidatedFinding.status.in_(OPEN_FINDING))).all()
    kev_cves = set(s.execute(select(VulnIntel.cve).where(VulnIntel.kev.is_(True))).scalars())
    kev_hosts = len({a for a, c, _ in open_f if c in kev_cves})
    exposed_hosts = len({a for a, _, e in open_f if e})
    mis = s.execute(select(CloudMisconfiguration.resource_id, CloudMisconfiguration.status,
                           CloudMisconfiguration.severity)).all()
    resources = {r for r, _, _ in mis}
    bad = {r for r, st, sev in mis if st in OPEN_MISCONFIG and str(sev).lower() in ("high", "critical")}
    # the case window ends at the newest case, not the wall clock: replayed or quiet periods keep their data
    newest = s.execute(select(Case.created_at).where(Case.domain.in_(("phishing", "incident")))
                       .order_by(Case.created_at.desc()).limit(1)).scalars().first()
    mix: Counter[str] = Counter()
    if newest is not None:
        mix = Counter(s.execute(select(Case.domain).where(Case.domain.in_(("phishing", "incident")),
                                                          Case.created_at >= newest - timedelta(days=CASE_WINDOW_DAYS)))
                      .scalars())
    try:
        cov = coverage(s, registry.enabled_names())["summary"]
    except Exception:  # noqa: BLE001 - a coverage table that cannot be read leaves that input out, never the suggestion
        cov = {}
    f = {"tools": tools, "hosts": hosts, "people": people, "kev_hosts": kev_hosts, "exposed_hosts": exposed_hosts,
         "cloud_resources": len(resources), "cloud_resources_bad": len(bad),
         "cases_phishing": mix.get("phishing", 0), "cases_incident": mix.get("incident", 0),
         "techniques": int(cov.get("techniques") or 0), "techniques_covered": int(cov.get("covered") or 0),
         "coverage_pct": cov.get("weighted_coverage_pct")}
    f["evidence"] = _evidence(f)
    return f


def _evidence(f: dict[str, Any]) -> list[dict[str, Any]]:
    """The facts as numbered evidence: what the analysis may cite and the only figures it may state."""
    names = {k: v[0] for k, v in PILLARS.items()}
    ev = []
    for k, t in f["tools"].items():
        ev.append({"id": f"T-{k}", "source": "connected tools",
                   "claim": (f"{names[k]} is fed by {', '.join(t)}" if t else
                             f"No connected tool feeds the {names[k]} pillar")})
    ev.append({"id": "X1", "source": "estate", "claim": f"{f['hosts']} hosts and {f['people']} people on record"})
    ev.append({"id": "X2", "source": "vulnerability", "claim":
               f"{f['kev_hosts']} of {f['hosts']} hosts have an open known-exploited (CISA KEV) vulnerability"})
    ev.append({"id": "X3", "source": "vulnerability", "claim":
               f"{f['exposed_hosts']} of {f['hosts']} hosts have an open internet-exposed finding"})
    ev.append({"id": "X4", "source": "cloud", "claim":
               f"{f['cloud_resources_bad']} of {f['cloud_resources']} cloud resources have an open high or critical "
               "misconfiguration"})
    total = f["cases_phishing"] + f["cases_incident"]
    ev.append({"id": "X5", "source": "cases", "claim":
               f"{f['cases_phishing']} phishing and {f['cases_incident']} incident cases in the {CASE_WINDOW_DAYS} days "
               f"up to the newest case ({total} in all)"})
    if f["techniques"]:
        ev.append({"id": "X6", "source": "ATT&CK coverage", "claim":
                   f"The enabled tools see {f['techniques_covered']} of {f['techniques']} ATT&CK techniques "
                   f"(weighted coverage {round(f['coverage_pct'] or 0)} %)"})
    return ev


# ----------------------------------------------------------------------------------------------- the formula
def _allocate(raw: dict[str, float]) -> dict[str, int]:
    """Scale raw points to whole weights, each MIN-MAX, together exactly TOTAL (deterministic)."""
    fixed: dict[str, float] = {}
    t: dict[str, float] = {}
    while True:
        free = [k for k in PILLARS if k not in fixed]
        if not free:
            t = {}
            break
        left = TOTAL - sum(fixed.values())
        mass = sum(raw[k] for k in free)
        t = {k: (raw[k] * left / mass if mass > 0 else left / len(free)) for k in free}
        low = [k for k in free if t[k] < MIN_WEIGHT]
        high = [k for k in free if t[k] > MAX_WEIGHT]
        if not low and not high:
            break
        for k in low:
            fixed[k] = MIN_WEIGHT
        if not low:                          # cap the over-weighted only once nothing falls below the floor
            for k in high:
                fixed[k] = MAX_WEIGHT
    exact = {k: min(MAX_WEIGHT, max(MIN_WEIGHT, v)) for k, v in {**fixed, **t}.items()}
    out = {k: int(exact[k]) for k in PILLARS}
    # whole numbers: hand out what rounding down left over by the largest remainder (ties in pillar order), and
    # take back any excess from the smallest - always within MIN-MAX and to exactly TOTAL
    order = sorted(PILLARS, key=lambda k: (-(exact[k] - out[k]), list(PILLARS).index(k)))
    while sum(out.values()) < TOTAL:
        k = next(x for x in order if out[x] < MAX_WEIGHT)
        out[k] += 1
        order = order[order.index(k) + 1:] + order[:order.index(k) + 1]
    while sum(out.values()) > TOTAL:
        k = next(x for x in reversed(order) if out[x] > MIN_WEIGHT)
        out[k] -= 1
        order = [k] + [x for x in order if x != k]
    return out


def suggest(f: dict[str, Any], profile: dict[str, Any]) -> dict[str, Any]:
    """The suggested weights and, per pillar, the reasons with their points and evidence. Same inputs, same weights."""
    names = {k: v[0] for k, v in PILLARS.items()}
    raw = {k: float(DEFAULT_WEIGHTS[k]) for k in PILLARS}
    why: dict[str, list[dict[str, Any]]] = {k: [{"text": "the platform's default weight, the starting point",
                                                  "points": DEFAULT_WEIGHTS[k], "evidence_ids": []}] for k in PILLARS}
    notes: list[str] = []

    def add(k: str, pts: int, text: str, ids: list[str]) -> None:
        if pts:
            raw[k] += pts
            why[k].append({"text": text, "points": pts, "evidence_ids": ids})

    hosts = f["hosts"]
    if hosts:
        add("vulnerability", round(10 * f["kev_hosts"] / hosts),
            f"{f['kev_hosts']} of {hosts} hosts carry a known-exploited vulnerability", ["X2"])
        add("vulnerability", round(6 * f["exposed_hosts"] / hosts),
            f"{f['exposed_hosts']} of {hosts} hosts have an internet-exposed finding", ["X3"])
    if f["cloud_resources"]:
        add("cloud", round(8 * f["cloud_resources_bad"] / f["cloud_resources"]),
            f"{f['cloud_resources_bad']} of {f['cloud_resources']} cloud resources have a serious misconfiguration",
            ["X4"])
    total = f["cases_phishing"] + f["cases_incident"]
    if total >= MIN_CASES_FOR_MIX:
        ph, inc = f["cases_phishing"] / total, f["cases_incident"] / total
        add("email", round(8 * ph), f"{f['cases_phishing']} of {total} recent cases were phishing", ["X5"])
        add("identity", round(4 * ph), f"{f['cases_phishing']} of {total} recent cases were phishing, which aims at "
            "accounts", ["X5"])
        add("endpoint", round(8 * inc), f"{f['cases_incident']} of {total} recent cases were incidents", ["X5"])
        add("response", round(4 * inc), f"{f['cases_incident']} of {total} recent cases were incidents", ["X5"])
    else:
        notes.append(f"Only {total} cases so far (fewer than {MIN_CASES_FOR_MIX}): where incidents happen is left out "
                     "of the suggestion.")
    if f["techniques"]:
        gap = 1 - (f["coverage_pct"] or 0) / 100
        add("detection", round(10 * gap), f"the tools see {f['techniques_covered']} of {f['techniques']} ATT&CK "
            "techniques; the rest are blind spots", ["X6"])
    for key, answer in profile.items():
        for a in (answer if isinstance(answer, list) else [answer]):
            for k, pts in PROFILE_POINTS.get((key, a), {}).items():
                add(k, pts, f"setup answer: {PROFILE[key][0].lower()} - {a.replace('_', ' ')}", [])
    for k, t in f["tools"].items():
        if not t:      # no data for this pillar: the minimum, whatever else applies
            raw[k] = 0.0
            why[k] = [{"text": f"no connected tool feeds {names[k]}: kept at the minimum", "points": 0,
                       "evidence_ids": [f"T-{k}"]}]
    raw = {k: max(0.0, v) for k, v in raw.items()}
    weights = _allocate(raw)
    return {"weights": weights, "reasons": why, "raw_points": {k: round(v, 2) for k, v in raw.items()},
            "notes": notes, "formula_version": FORMULA_VERSION,
            "limits": {"min": MIN_WEIGHT, "max": MAX_WEIGHT, "total": TOTAL}}


# ------------------------------------------------------------------------------------------- the code's checks
def rule_tensions(weights: dict[str, int], f: dict[str, Any]) -> list[dict[str, Any]]:
    """Tensions the code itself sees between the weights and the facts (always shown, model or not)."""
    names = {k: v[0] for k, v in PILLARS.items()}
    out = []
    for k, t in f["tools"].items():
        if t and weights.get(k, 0) <= MIN_WEIGHT:
            out.append({"pillar": k, "text": f"{names[k]} is at the minimum although {', '.join(t)} feeds it.",
                        "evidence_ids": [f"T-{k}"], "by": "rule"})
        if not t and weights.get(k, 0) > MIN_WEIGHT:
            out.append({"pillar": k, "text": f"{names[k]} is above the minimum but no connected tool feeds it: it has "
                        "no data, so the other pillars share its weight until a tool is connected.",
                        "evidence_ids": [f"T-{k}"], "by": "rule"})
    total = f["cases_phishing"] + f["cases_incident"]
    if total >= MIN_CASES_FOR_MIX and f["cases_phishing"] * 10 >= 4 * total and weights.get("email", 0) <= 10:
        out.append({"pillar": "email", "text": "Phishing is a large share of recent cases while Email carries a small "
                    "weight.", "evidence_ids": ["X5"], "by": "rule"})
    if f["kev_hosts"] and weights.get("vulnerability", 0) <= 10:
        out.append({"pillar": "vulnerability", "text": "Hosts carry known-exploited vulnerabilities while "
                    "Vulnerability exposure carries a small weight.", "evidence_ids": ["X2"], "by": "rule"})
    if f["techniques"] and (f["coverage_pct"] or 0) < 50 and weights.get("detection", 0) <= 10:
        out.append({"pillar": "detection", "text": "Most ATT&CK techniques are blind spots while Detection coverage "
                    "carries a small weight.", "evidence_ids": ["X6"], "by": "rule"})
    return out


# ------------------------------------------------------------------------------------------------ the analysis
def _weight_evidence(weights: dict[str, int], suggestion: dict[str, Any] | None, mode: str) -> list[dict[str, Any]]:
    names = {k: v[0] for k, v in PILLARS.items()}
    ev = []
    for k in PILLARS:
        claim = f"{names[k]} weight under review: {weights[k]} of {TOTAL}"
        if suggestion:
            sw = suggestion["weights"][k]
            reasons = "; ".join(r["text"] for r in suggestion["reasons"][k])
            claim += (f" (the formula suggested {sw}: {reasons})" if sw != weights[k] or mode == "manual"
                      else f" (as the formula suggested: {reasons})")
        ev.append({"id": f"W-{k}", "source": "weights", "claim": claim})
    return ev


def _clean_tensions(raw: Any, ev: list[dict[str, Any]], question: str) -> list[dict[str, Any]]:
    """The model's tensions, kept only when they name a pillar, cite evidence, state no figure the cited evidence
    lacks, and propose no value."""
    from soc_platform.llm.gateway import model_choice, model_ids, model_list, unsupported_numbers

    by_id = {e["id"]: e["claim"] for e in ev}
    out = []
    for t in model_list(raw)[:12]:
        if not isinstance(t, dict) or not isinstance(t.get("text"), str) or not t["text"].strip():
            continue
        text = t["text"].strip()[:600]
        ids = model_ids(t, set(by_id))
        pillar = model_choice(t.get("pillar"), PILLARS, None)
        if not ids or pillar is None or _PROPOSES_VALUE.search(text):
            continue
        if unsupported_numbers(text, question + " " + " ".join(by_id[i] for i in ids)):
            continue
        out.append({"pillar": pillar, "text": text, "evidence_ids": ids, "by": "ai"})
    return out


def _without_proposals(out: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    """The model's summary and claims minus any sentence or claim that proposes a value for a weight."""
    claims = [c for c in out.get("claims") or [] if not _PROPOSES_VALUE.search(c.get("text", ""))]
    summary = " ".join(x for x in re.split(r"(?<=[.!?])\s+", out.get("summary") or "")
                       if x and not _PROPOSES_VALUE.search(x))
    return summary, claims


def deterministic_review(weights: dict[str, int], f: dict[str, Any], suggestion: dict[str, Any] | None,
                         mode: str) -> dict[str, Any]:
    """The platform's own analysis, from the figures: what the weights emphasise and why."""
    names = {k: v[0] for k, v in PILLARS.items()}
    top = sorted(PILLARS, key=lambda k: (-weights[k], list(PILLARS).index(k)))[:3]
    summary = ("The weights put most emphasis on " + ", ".join(f"{names[k]} ({weights[k]})" for k in top[:-1])
               + f" and {names[top[-1]]} ({weights[top[-1]]}).")
    if suggestion and mode == "manual":
        moved = [k for k in PILLARS if weights[k] != suggestion["weights"][k]]
        summary += (f" {len(moved)} of {len(PILLARS)} differ from what the formula suggests." if moved else
                    " They match what the formula suggests.")
    claims = []
    for k in top:
        if suggestion:
            extra = [r for r in suggestion["reasons"][k] if r["evidence_ids"]]
            for r in extra[:2]:
                claims.append({"text": f"{names[k]}: {r['text']}.", "kind": "fact", "evidence_ids": r["evidence_ids"]})
    if not claims:
        claims = [{"text": f"{names[k]}: {', '.join(f['tools'][k]) or 'no connected tool'}.", "kind": "fact",
                   "evidence_ids": [f"T-{k}"]} for k in top if k in f["tools"]]
    return {"summary": summary, "claims": claims, "source": "deterministic"}


def review(gw: Any, weights: dict[str, int], f: dict[str, Any], suggestion: dict[str, Any] | None,
           mode: str) -> dict[str, Any]:
    """The AI's review of a set of weights (and the code's own checks). Changes nothing; returns words."""
    ev = f["evidence"] + _weight_evidence(weights, suggestion, mode)
    question = ("Review these Dome Score pillar weights for this organisation. Explain why they are reasonable given "
                "the evidence, and name any tension between a weight and the evidence (a pillar that may count too "
                "little or too much). Never propose a value for a weight: describe the tension in words and let the "
                "lead decide. Use only the evidence given.")
    out = None
    if gw is not None:
        out = gw.grounded("dome.weights_review", question, ev, extra_schema=(
            ', "tensions": [{"pillar": "identity|endpoint|vulnerability|cloud|email|response|detection|tool_health", '
            '"text": "...", "evidence_ids": ["X1"]}]'))
    if out is not None and out.get("source") == "llm":
        summary, claims = _without_proposals(out)
        res = {"summary": summary or deterministic_review(weights, f, suggestion, mode)["summary"],
               "claims": claims, "source": "llm",
               "tensions": _clean_tensions(out.get("tensions"), ev, question)}
    else:
        res = {**deterministic_review(weights, f, suggestion, mode), "tensions": []}
    res["tensions"] = rule_tensions(weights, f) + res["tensions"]
    res["evidence"] = ev
    return res


def answer(gw: Any, question: str, weights: dict[str, int], f: dict[str, Any],
           suggestion: dict[str, Any] | None, mode: str) -> dict[str, Any]:
    """A lead's question about the weights, answered only from the evidence."""
    ev = f["evidence"] + _weight_evidence(weights, suggestion, mode)
    q = (f"A security lead asks about the Dome Score pillar weights: {question}\nAnswer from the evidence only. Never "
         "propose a value for a weight.")
    out = gw.grounded("dome.weights_qa", q, ev) if gw is not None else None
    if out is not None and out.get("source") == "llm":
        summary, claims = _without_proposals(out)
        return {"summary": summary, "claims": claims, "source": "llm", "evidence": ev}
    names = {k: v[0] for k, v in PILLARS.items()}
    asked = [k for k in PILLARS if names[k].lower().split()[0] in question.lower() or k in question.lower()]
    claims = []
    for k in asked or sorted(PILLARS, key=lambda k: -weights[k])[:2]:
        reasons = (suggestion or {}).get("reasons", {}).get(k) or []
        text = f"{names[k]} is weighted {weights[k]} of {TOTAL}"
        text += (": " + "; ".join(r["text"] for r in reasons) + ".") if reasons else "."
        claims.append({"text": text, "kind": "fact", "evidence_ids": [f"W-{k}"]})
    return {"summary": "Answered by the platform from the formula's reasons.", "claims": claims,
            "source": "deterministic", "evidence": ev}


def draft_profile(gw: Any, description: str, f: dict[str, Any]) -> dict[str, Any]:
    """Setup answers drafted for the lead to confirm: by the model from the lead's description, else by the platform
    from the estate (where systems run, staff numbers). Only the fixed choices survive; nothing counts until confirmed."""
    from soc_platform.llm.gateway import BudgetExceeded, model_choice, model_list

    answers: dict[str, Any] = {}
    reasons: dict[str, str] = {}
    source = "platform"
    if gw is not None and description.strip():
        listing = "\n".join(f"- {k}: {q}; choose {f'up to {MAX_CONCERNS} of' if multi else 'one of'} "
                            f"{', '.join(c)}" for k, (q, c, multi) in PROFILE.items())
        facts_text = "\n".join(e["claim"] for e in f["evidence"])
        try:
            data = gw.complete_json(
                "dome.profile_draft", "You fill in a short setup form for a security platform from what a security "
                "lead wrote about their organisation and the estate facts. Choose only from the choices listed; leave "
                "a question out when the text does not say.",
                f"QUESTIONS:\n{listing}\n\nESTATE FACTS:\n{facts_text}\n\nTHE LEAD WROTE:\n{description[:2000]}\n\n"
                'Return JSON: {"answers": {"industry": "...", "hosting": "...", "concerns": ["..."], '
                '"regulated_data": "...", "size": "..."}, "reasons": {"industry": "<one line>"}}', tier="small")
        except BudgetExceeded:
            data = None
        if isinstance(data, dict) and isinstance(data.get("answers"), dict):
            source = "llm"
            got, why = data["answers"], data.get("reasons") if isinstance(data.get("reasons"), dict) else {}
            for k, (_, choices, multi) in PROFILE.items():
                if multi:
                    vals = [x for x in model_list(got.get(k)) if isinstance(x, str) and x in choices]
                    if vals:
                        answers[k] = sorted(set(vals), key=choices.index)[:MAX_CONCERNS]
                else:
                    v = model_choice(got.get(k), choices, None)
                    if v is not None:
                        answers[k] = v
                if k in answers and isinstance(why.get(k), str):
                    reasons[k] = why[k].strip()[:300]
    if "hosting" not in answers:
        if f["cloud_resources"] and f["cloud_resources"] >= f["hosts"]:
            answers["hosting"], reasons["hosting"] = "mostly_cloud", "more cloud resources than hosts on record"
        elif f["cloud_resources"]:
            answers["hosting"], reasons["hosting"] = "hybrid", "both hosts and cloud resources on record"
        elif f["hosts"]:
            answers["hosting"], reasons["hosting"] = "mostly_on_premises", "hosts on record, no cloud resources"
    if "size" not in answers and f["people"]:
        n = f["people"]
        answers["size"] = "under_500" if n < 500 else "500_to_5000" if n <= 5000 else "over_5000"
        reasons["size"] = f"{n} people on record"
    return {"answers": answers, "reasons": reasons, "source": source,
            "note": "A draft: check every answer - only the answers you confirm count."}


# ------------------------------------------------------------------------------------- history and the archive
def pillar_figures(dome: dict[str, Any]) -> dict[str, Any]:
    """What a daily snapshot keeps besides the score: each pillar's score, the weights and the baseline in force."""
    return {"dome_pillars": {p["key"]: p["score"] for p in dome.get("pillars") or []},
            "dome_weights": dict(dome.get("weights") or {}),
            "dome_baseline": (dome.get("baseline") or {}).get("version")}


def restate(figures: dict[str, Any], weights: dict[str, int]) -> int | None:
    """A stored day's score under other weights: pure arithmetic over its stored pillar scores (None without them)."""
    pillars = figures.get("dome_pillars")
    if not isinstance(pillars, dict) or not pillars:
        return None
    measured = {k: {"score": pillars.get(k), "detail": "", "good": None, "total": None} for k in PILLARS}
    return combine(measured, weights)["score"]


def history(s: Session) -> dict[str, Any]:
    """The trend under the current weights (comparable), and the archive as reported at the time (never changed)."""
    from soc_platform.api.executive import PostureSnapshot

    current = WeightStore(s).active()
    rows = list(s.execute(select(PostureSnapshot).order_by(PostureSnapshot.day)).scalars())
    trend, archive = [], []
    for r in rows:
        fig = r.figures or {}
        restated = restate(fig, current)
        trend.append({"day": r.day, "score": restated, "restated": restated is not None})
        archive.append({"day": r.day, "score": fig.get("dome_score"), "baseline": fig.get("dome_baseline"),
                        "weights": fig.get("dome_weights")})
    rebaselines = [{"version": b.version, "kind": b.kind, "day": b.created_at.date().isoformat(),
                    "approved_by": b.approved_by}
                   for b in s.execute(select(DomeBaseline).order_by(DomeBaseline.version)).scalars()]
    missing = sum(1 for t in trend if not t["restated"])
    return {"trend": trend, "archive": archive, "rebaselines": rebaselines, "weights": current,
            "note": (f"{missing} day(s) recorded before pillar scores were kept: shown in the archive as reported, "
                     "not recalculated in the trend." if missing else None)}


# ------------------------------------------------------------------------------------------------- the store
def _public(b: DomeBaseline | None) -> dict[str, Any] | None:
    if b is None:
        return None
    return {"version": b.version, "kind": b.kind, "mode": b.mode, "weights": dict(b.weights),
            "suggested": b.suggested, "inputs": b.inputs, "analysis": b.analysis, "note": b.note,
            "proposed_by": b.proposed_by, "approved_by": b.approved_by, "created_at": b.created_at.isoformat()}


def _proposal(r: DomeRebaseline | None) -> dict[str, Any] | None:
    if r is None:
        return None
    return {"id": r.id, "status": r.status, "mode": r.mode, "weights": dict(r.weights), "suggested": r.suggested,
            "inputs": r.inputs, "analysis": r.analysis, "note": r.note, "proposed_by": r.proposed_by,
            "decided_by": r.decided_by, "decision_note": r.decision_note, "created_at": r.created_at.isoformat(),
            "decided_at": r.decided_at.isoformat() if r.decided_at else None}


class BaselineStore:
    def __init__(self, session: Session) -> None:
        self.s = session

    def current_row(self) -> DomeBaseline | None:
        return self.s.execute(select(DomeBaseline).order_by(DomeBaseline.version.desc()).limit(1)).scalars().first()

    def current(self) -> dict[str, Any] | None:
        return _public(self.current_row())

    def versions(self) -> list[dict[str, Any]]:
        return [_public(b) for b in self.s.execute(select(DomeBaseline).order_by(DomeBaseline.version.desc()))
                .scalars()]

    def open_proposal(self) -> dict[str, Any] | None:
        return _proposal(self.s.execute(select(DomeRebaseline).where(DomeRebaseline.status == "proposed")
                                        .order_by(DomeRebaseline.created_at.desc()).limit(1)).scalars().first())

    def proposals(self, limit: int = 20) -> list[dict[str, Any]]:
        return [_proposal(r) for r in self.s.execute(select(DomeRebaseline).order_by(DomeRebaseline.created_at.desc())
                                                       .limit(limit)).scalars()]

    def record_analysis(self, kind: str, by: Any, output: dict[str, Any], *, weights: dict[str, int] | None = None,
                        question: str = "") -> str:
        row = DomeAnalysis(kind=kind, weights=copy.deepcopy(weights), question=question[:2000],
                           output={k: v for k, v in output.items() if k != "evidence"}, created_by=by.id)
        self.s.add(row)
        self.s.flush()
        return row.id

    def _analysis_for(self, analysis_id: str | None, weights: dict[str, int]) -> dict[str, Any] | None:
        """The review the lead read, if it was of these exact weights (a review of other weights is not theirs)."""
        if not analysis_id:
            return None
        a = self.s.get(DomeAnalysis, analysis_id)
        if a is None or a.kind != "review":
            raise KeyError("that analysis does not exist")
        return {"id": a.id, **a.output, "of_these_weights": a.weights == weights}

    def _inputs(self, mode: str, profile: dict[str, Any], f: dict[str, Any], sug: dict[str, Any] | None,
                weights: dict[str, int]) -> dict[str, Any]:
        return {"profile": profile, "facts": {k: v for k, v in f.items() if k != "evidence"},
                "formula_version": FORMULA_VERSION, "suggestion_reasons": (sug or {}).get("reasons"),
                "suggestion_notes": (sug or {}).get("notes"),
                "human_changes": ({k: {"suggested": sug["weights"][k], "chosen": weights[k]} for k in PILLARS
                                   if sug["weights"][k] != weights[k]} if sug else None)}

    def _check(self, by: Any, mode: str, weights: Any) -> None:
        _is_lead(by)
        if mode not in MODES:
            raise ValueError(f"mode: one of {', '.join(MODES)}")
        problems = validate(weights)
        if problems:
            raise ValueError("; ".join(problems))

    def fix_initial(self, by: Any, *, mode: str, weights: dict[str, int], profile: Any, note: str,
                    f: dict[str, Any], analysis_id: str | None = None) -> dict[str, Any]:
        """The first baseline: one lead. The suggestion is recomputed here - never taken from the request."""
        from soc_platform.core.audit import AuditLog

        self._check(by, mode, weights)
        prof = clean_profile(profile)
        if self.current_row() is not None:
            raise BaselineConflict("the weights are already fixed - propose a re-baseline to change them")
        sug = suggest(f, prof) if mode == "autonomous" else None
        analysis = self._analysis_for(analysis_id, weights)
        row = DomeBaseline(version=1, kind="initial", mode=mode, weights=dict(weights),
                           suggested=sug["weights"] if sug else None, inputs=self._inputs(mode, prof, f, sug, weights),
                           analysis=analysis, note=(note or "")[:2000], proposed_by=by.id, approved_by=by.id)
        self.s.add(row)
        self.s.flush()
        WeightStore(self.s).save(weights, by, f"Baseline 1 ({mode})" + (f": {note}" if note else ""), _baseline=True)
        AuditLog(self.s).append(actor_type=by.actor_type, actor_id=by.id, event_type="dome_score.baseline_fixed",
                                subject_type="dome_score", subject_id="baseline:1",
                                payload={"mode": mode, "weights": weights, "suggested": row.suggested,
                                         "human_changes": row.inputs.get("human_changes"), "note": (note or "")[:500],
                                         "analysis": analysis and analysis.get("id")})
        return _public(row)

    def propose(self, by: Any, *, mode: str, weights: dict[str, int], profile: Any, note: str, f: dict[str, Any],
                impact: dict[str, Any]) -> dict[str, Any]:
        from soc_platform.core.audit import AuditLog

        self._check(by, mode, weights)
        prof = clean_profile(profile)
        cur = self.current_row()
        if cur is None:
            raise BaselineConflict("the weights are not fixed yet - fix the first baseline instead")
        if not (note or "").strip():
            raise ValueError("a re-baseline needs a reason")
        if self.open_proposal() is not None:
            raise BaselineConflict("a re-baseline is already waiting for a decision")
        if dict(cur.weights) == weights:
            raise ValueError("these are the weights already in force")
        sug = suggest(f, prof) if mode == "autonomous" else None
        row = DomeRebaseline(mode=mode, weights=dict(weights), suggested=sug["weights"] if sug else None,
                             inputs={**self._inputs(mode, prof, f, sug, weights), "from_version": cur.version,
                                     "from_weights": dict(cur.weights)},
                             analysis={k: v for k, v in impact.items() if k != "evidence"},
                             note=note.strip()[:2000], proposed_by=by.id)
        self.s.add(row)
        self.s.flush()
        AuditLog(self.s).append(actor_type=by.actor_type, actor_id=by.id, event_type="dome_score.rebaseline_proposed",
                                subject_type="dome_score", subject_id=f"rebaseline:{row.id}",
                                payload={"mode": mode, "from": dict(cur.weights), "to": weights,
                                         "note": note.strip()[:500]})
        return _proposal(row)

    def decide(self, by: Any, proposal_id: str, *, approve: bool, note: str = "") -> dict[str, Any]:
        """A different lead approves or rejects. Exactly once: a conditional update on the proposal's status."""
        from soc_platform.core.audit import AuditLog
        from soc_platform.core.auth import same_person

        _is_lead(by)
        r = self.s.get(DomeRebaseline, proposal_id)
        if r is None:
            raise KeyError("no such re-baseline proposal")
        if r.status != "proposed":
            raise BaselineConflict(f"this proposal was already {r.status}")
        if approve and same_person(by.id, r.proposed_by):
            raise PermissionError("a different lead approves a re-baseline (four-eyes)")
        cur = self.current_row()
        if approve and (cur is None or cur.version != (r.inputs or {}).get("from_version")):
            raise BaselineConflict("the baseline changed since this was proposed - propose again")
        status = "approved" if approve else "rejected"
        done = self.s.execute(update(DomeRebaseline).where(DomeRebaseline.id == r.id,
                                                           DomeRebaseline.status == "proposed")
                              .values(status=status, decided_by=by.id, decision_note=(note or "")[:2000],
                                      decided_at=utcnow()).execution_options(synchronize_session=False)).rowcount
        if done != 1:
            raise BaselineConflict("this proposal was decided at the same moment by someone else")
        self.s.refresh(r)
        out: dict[str, Any] = {"proposal": _proposal(r), "baseline": None}
        if approve:
            v = cur.version + 1
            row = DomeBaseline(version=v, kind="rebaseline", mode=r.mode, weights=dict(r.weights),
                               suggested=r.suggested, inputs=r.inputs, analysis=r.analysis, note=r.note,
                               proposed_by=r.proposed_by, approved_by=by.id)
            self.s.add(row)
            self.s.flush()
            WeightStore(self.s).save(dict(r.weights), by, f"Baseline {v} (re-baseline): {r.note}"[:2000],
                                     _baseline=True)
            out["baseline"] = _public(row)
        AuditLog(self.s).append(actor_type=by.actor_type, actor_id=by.id,
                                event_type=f"dome_score.rebaseline_{status}", subject_type="dome_score",
                                subject_id=f"rebaseline:{r.id}",
                                payload={"proposed_by": r.proposed_by, "note": (note or "")[:500],
                                         "version": out["baseline"]["version"] if out["baseline"] else None})
        return out


def impact(gw: Any, s: Session, old: dict[str, int], new: dict[str, int], f: dict[str, Any]) -> dict[str, Any]:
    """What a re-baseline changes: today's score and the recalculated trend under the old and the new weights."""
    from soc_platform.api.executive import PostureSnapshot

    names = {k: v[0] for k, v in PILLARS.items()}
    rows = [r.figures or {} for r in s.execute(select(PostureSnapshot).order_by(PostureSnapshot.day)).scalars()]
    pairs = [(restate(x, old), restate(x, new)) for x in rows]
    pairs = [(a, b) for a, b in pairs if a is not None and b is not None]
    ev = [{"id": f"C-{k}", "source": "weights", "claim": f"{names[k]}: {old[k]} now, {new[k]} proposed"}
          for k in PILLARS]
    if pairs:
        mo, mn = round(sum(a for a, _ in pairs) / len(pairs)), round(sum(b for _, b in pairs) / len(pairs))
        ev.append({"id": "H1", "source": "score history", "claim":
                   f"Over {len(pairs)} recorded day(s) the score averages {mo} under the current weights and {mn} "
                   "under the proposed ones"})
        ev.append({"id": "H2", "source": "score history", "claim":
                   f"Latest recorded day: {pairs[-1][0]} under the current weights, {pairs[-1][1]} under the proposed "
                   "ones"})
    ev.append({"id": "H3", "source": "score history", "claim":
               f"{len(rows) - len(pairs)} recorded day(s) have no pillar scores and cannot be recalculated"})
    question = ("Explain what this re-baseline of the Dome Score weights changes: which pillars gain or lose "
                "influence and how the recalculated score history moves. Past scores as reported stay in the archive. "
                "Use only the evidence given; never propose another value.")
    out = gw.grounded("dome.rebaseline_impact", question, ev) if gw is not None else None
    if out is not None and out.get("source") == "llm":
        summary, claims = _without_proposals(out)
        return {"summary": summary, "claims": claims, "source": "llm", "evidence": ev}
    up = [k for k in PILLARS if new[k] > old[k]]
    down = [k for k in PILLARS if new[k] < old[k]]
    summary = ("More weight on " + (", ".join(names[k] for k in up) or "no pillar") + "; less on "
               + (", ".join(names[k] for k in down) or "no pillar") + ".")
    claims = [{"text": e["claim"] + ".", "kind": "fact", "evidence_ids": [e["id"]]} for e in ev if e["id"][0] == "H"]
    return {"summary": summary, "claims": claims, "source": "deterministic", "evidence": ev}
