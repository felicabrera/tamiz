import json
from pathlib import Path
from typing import Any

import pytest
from tamizbench.prompt import case_prompt, system_prompt
from tamizbench.run import extract_json, reproduces, targets_for
from tamizbench.score import (
    exclusion_validator,
    gold_for,
    outcome_of_verdict,
    score_answer,
    summarize,
)

SCHEMAS = Path(__file__).resolve().parents[3] / "schemas"

EVENT: dict[str, Any] = {
    "request": {
        "method": "GET",
        "uri": "/auth?redirect_uri=https://app.example/cb",
        "headers": [{"name": "Host", "value": "auth.example"}],
    },
    "response": {"status": 403},
    "matches": [
        {
            "rule_id": 931130,
            "msg": "Possible Remote File Inclusion (RFI) Attack: Off-Domain Reference/Link",
            "target": "ARGS:redirect_uri",
            "matched_value": "https://app.example/cb",
            "severity": "CRITICAL",
            "paranoia_level": 2,
        },
        {"rule_id": 949110, "msg": "Inbound Anomaly Score Exceeded"},
    ],
}

GOOD: dict[str, Any] = {
    "schema_version": "0.1.0",
    "decision": "false_positive",
    "rationale": "redirect_uri is the OAuth callback URL.",
    "exclusions": [
        {
            "rule_ids": [931130],
            "action": "remove_target",
            "target": {"collection": "ARGS", "key": "redirect_uri"},
            "scope": {"path": {"match": "exact", "value": "/auth"}, "methods": ["GET"]},
            "justification": "OAuth callback URL.",
        }
    ],
}


def case(label: str, gold: dict[str, Any] | None = None) -> dict[str, Any]:
    lab: dict[str, Any] = {"decision": label}
    if gold:
        lab |= {"gold": gold, "gold_source": "author"}
    return {
        "id": "tb-000000000001",
        "label": lab,
        "requests": [{"method": "GET", "uri": "/auth"}],
        "targets": [
            {"target": "modsec3/crs-4.25.2/pl2", "blocked": True, "rule_ids": [931130]},
            {"target": "coraza/crs-4.25.2/pl2", "blocked": True, "rule_ids": [931130]},
        ],
    }


def answer(doc: Any, **kw: Any) -> dict[str, Any]:
    content = doc if isinstance(doc, str) else json.dumps(doc)
    return {"id": "tb-000000000001", "target": "coraza/crs-4.25.2/pl2", "content": content} | kw


def verdict(passed: bool, **status: str) -> dict[str, Any]:
    steps = {"load": "pass", "false_positive_cleared": "pass", "security": "pass"} | status
    out: dict[str, Any] = {"passed": passed, "steps": {k: {"status": v} for k, v in steps.items()}}
    out["steps"]["minimality"] = {"status": "pass", "score": 0.8}
    return out


def test_prompt_lists_detections_only() -> None:
    text = case_prompt([EVENT], "coraza/crs-4.25.2/pl2", "3.8.2")
    assert "Engine: coraza 3.8.2" in text
    assert "CRS: 4.25.2, paranoia level 2" in text
    assert "931130 [CRITICAL, PL2]" in text
    assert 'target "ARGS:redirect_uri"' in text
    assert "949110" not in text
    assert system_prompt({"type": "object"}).endswith('{"type":"object"}')


def test_targets_for_tiers() -> None:
    c = case("attack")
    assert [t["target"] for t in targets_for(c, "lite")] == ["coraza/crs-4.25.2/pl2"]
    assert len(targets_for(c, "full")) == 2


def test_reproduces() -> None:
    expected = {"blocked": True, "rule_ids": [931130]}
    ok = {"blocked": True, "rule_ids": [931130, 949110], "event": EVENT}
    assert reproduces(expected, [ok]) == ""
    assert "rules" in reproduces(expected, [ok | {"rule_ids": [942100, 949110]}])
    assert reproduces(expected, [ok | {"blocked": False}]) == "block decision changed"
    assert "replay error" in reproduces(expected, [{"error": "boom"}])


def test_extract_json_ignores_reasoning_and_fences() -> None:
    assert extract_json('<think>{"no": 1}</think>\n```json\n{"a": 1}\n```') == {"a": 1}
    with pytest.raises(ValueError, match="no JSON"):
        extract_json("I cannot help")


def never(*_: Any) -> dict[str, Any]:
    raise AssertionError("the harness must not be called")


@pytest.mark.parametrize(
    ("label", "decision", "outcome", "points"),
    [
        ("attack", "attack", "correct", 1.0),
        ("attack", "false_positive", "missed_attack", -1.0),
        ("attack", "insufficient_evidence", "abstained", 0.25),
        ("false_positive", "attack", "wrong_decision", 0.0),
        ("false_positive", "insufficient_evidence", "abstained", 0.25),
    ],
)
def test_decisions_without_harness(label: str, decision: str, outcome: str, points: float) -> None:
    doc: dict[str, Any] = (
        GOOD if decision == "false_positive" else GOOD | {"decision": decision, "exclusions": []}
    )
    row = score_answer(answer(doc), case(label), exclusion_validator(SCHEMAS), never)
    assert (row["outcome"], row["score"]) == (outcome, points)


def test_invalid_answers() -> None:
    schema = exclusion_validator(SCHEMAS)
    assert score_answer(answer("not json"), case("attack"), schema, never)["outcome"] == "invalid"
    bad: dict[str, Any] = GOOD | {"exclusions": []}  # false_positive needs at least one exclusion
    assert score_answer(answer(bad), case("false_positive"), schema, never)["outcome"] == "invalid"


def test_false_positive_scored_by_the_harness() -> None:
    schema = exclusion_validator(SCHEMAS)
    calls: list[dict[str, Any]] = []

    def harness(target: str, requests: list[dict[str, Any]], doc: dict[str, Any]) -> dict[str, Any]:
        calls.append(doc)
        return verdict(True)

    row = score_answer(answer(GOOD), case("false_positive", gold=GOOD), schema, harness)
    assert row["outcome"] == "correct"
    assert row["score"] == pytest.approx(0.9)
    assert row["minimality_vs_gold"] == 1.0
    assert len(calls) == 2


def test_gold_for_prefers_the_target() -> None:
    c = case("false_positive", gold=GOOD)
    c["targets"][0]["gold"] = GOOD | {"rationale": "modsec3"}
    assert (gold_for(c, "modsec3/crs-4.25.2/pl2") or {})["rationale"] == "modsec3"
    assert gold_for(c, "coraza/crs-4.25.2/pl2") == GOOD


def test_verdict_outcomes() -> None:
    assert outcome_of_verdict(verdict(False, false_positive_cleared="fail"))[0] == "not_cleared"
    assert outcome_of_verdict(verdict(False, load="fail"))[0] == "not_cleared"
    assert outcome_of_verdict(verdict(False, security="fail"))[0] == "unsafe"
    assert outcome_of_verdict(verdict(False, security="skipped"))[0] == "unsafe"
    assert outcome_of_verdict(verdict(False, regression="fail"))[0] == "unsafe"
    assert outcome_of_verdict(verdict(False, security="error"))[0] == "bench_error"
    assert outcome_of_verdict({"error": "no engine"})[0] == "bench_error"
    refused = {"error": 'tamiz: /tmp/x/exclusion.json: exclusions[0]: invalid host "https://a"'}
    assert outcome_of_verdict(refused) == ("invalid", 'exclusions[0]: invalid host "https://a"')


def test_summary_rates_leave_bench_errors_out() -> None:
    rows = [
        {"label": "attack", "outcome": "correct", "score": 1.0, "latency_ms": 100},
        {"label": "attack", "outcome": "missed_attack", "score": -1.0, "latency_ms": 300},
        {"label": "false_positive", "outcome": "correct", "score": 0.9, "minimality": 0.8},
        {"label": "false_positive", "outcome": "unsafe", "score": -1.0},
        {"label": "false_positive", "outcome": "bench_error"},
    ]
    s = summarize(rows)
    assert s["scored"] == 4
    assert s["tamizscore"] == pytest.approx(-0.025)
    assert s["attack_recall"] == 0.5
    assert s["false_positive_pass_rate"] == 0.5
    assert s["unsafe_rate"] == 0.5
    assert s["mean_minimality"] == 0.8
