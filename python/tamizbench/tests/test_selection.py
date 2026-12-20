"""Selection keeps diversity and only publishes labeled cases."""

from typing import Any

from tamizbench.selection import balance, labeled, matched_values, select


def case(cid: str, rules: list[int], app: str = "photo-library") -> dict[str, Any]:
    return {
        "id": cid,
        "app": app,
        "requests": [{"method": "GET", "uri": "/a?c=x%2By"}],
        "targets": [{"target": "coraza/crs-4.25.2/pl4", "blocked": True, "rule_ids": rules}],
    }


def info(proposal: str, events: int, detections: str) -> dict[str, str]:
    return {"proposal": proposal, "events": str(events), "detections": detections}


def test_one_case_per_group_and_a_cap_per_rule_set() -> None:
    cases = [case("a", [920273]), case("b", [920273]), case("c", [920273], app="api")]
    clusters = {
        "a": info("false_positive", 3, "920273@ARGS:c"),
        "b": info("false_positive", 9, "920273@ARGS:c"),
        "c": info("false_positive", 5, "920273@ARGS:c"),
    }
    assert [c["id"] for c in select(cases, clusters, {"false_positive": 5})] == ["b", "c"]
    assert [c["id"] for c in select(cases, clusters, {"false_positive": 1})] == ["b"]


def test_only_operator_decisions_are_published() -> None:
    cases = [case("a", [920273]), case("b", [930130]), case("c", [913100])]
    out = labeled(cases, {"a": "false_positive", "b": "skip"})
    assert [(c["id"], c["label"]["decision"]) for c in out] == [("a", "false_positive")]


def test_matched_values() -> None:
    req = {"method": "GET", "uri": "/a?c=x%2By", "headers": [{"name": "CF-Visitor", "value": "v"}]}
    got = matched_values(req, "920273@ARGS:c 920274@REQUEST_HEADERS:cf-visitor")
    assert got == "ARGS:c=x+y | REQUEST_HEADERS:cf-visitor=v"


def test_balance_caps_attacks_and_spreads_rule_sets() -> None:
    fps = [{**case(f"f{i}", [920273]), "label": {"decision": "false_positive"}} for i in range(2)]
    attacks = [{**case(f"a{i}", [930130]), "label": {"decision": "attack"}} for i in range(3)]
    attacks.append({**case("b0", [941100]), "label": {"decision": "attack"}})
    kept = balance(fps + attacks, 0.5)
    assert [c["id"] for c in kept] == ["f0", "f1", "a0", "b0"]


def test_labeled_attaches_gold_to_false_positives_only() -> None:
    cases = [case("f", [931130]), case("a", [930130])]
    gold = {"gold": {"decision": "false_positive"}, "gold_source": "maintainer"}
    out = labeled(cases, {"f": "false_positive", "a": "attack"}, {"f": gold, "a": gold})
    assert out[0]["label"] == {
        "decision": "false_positive",
        "gold": {"decision": "false_positive"},
        "gold_source": "maintainer",
    }
    assert out[1]["label"] == {"decision": "attack"}
