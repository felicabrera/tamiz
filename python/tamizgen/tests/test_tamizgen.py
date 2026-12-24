import json
from random import Random
from typing import Any

import pytest
from tamizgen import attacks
from tamizgen.apps import SPLITS, TEMPLATES, split_of
from tamizgen.generate import clean_event, jobs, signature
from tamizgen.oracle import Unsolved, matched_target, path_scope, solve
from tamizgen.request import Request


def test_templates_are_reproducible_and_encode() -> None:
    assert len({t.id for t in TEMPLATES}) == len(TEMPLATES)
    for t in TEMPLATES:
        a = [r.encode() for r in t.cluster(Random("s"))]
        assert a == [r.encode() for r in t.cluster(Random("s"))]
        for r in a:
            assert "{" not in r["uri"].partition("?")[0]
            host = next(h["value"] for h in r["headers"] if h["name"] == "Host")
            assert host.endswith(".example")


def test_every_split_has_applications() -> None:
    apps = {t.app for t in TEMPLATES}
    assert set(SPLITS) <= apps
    assert {split_of(a) for a in apps} == {"train", "val", "test"}


def test_attacks_of_the_splits_are_disjoint() -> None:
    assert set(attacks.PAYLOADS) == set(attacks.SCANS) == {"train", "val", "test"}
    payloads = [p for fs in attacks.PAYLOADS.values() for ps in fs.values() for p in ps]
    scans = [s for ss in attacks.SCANS.values() for s in ss]
    assert len(payloads) == len(set(payloads))
    assert len(scans) == len(set(scans))
    bench = [p for ps in attacks.PAYLOADS["test"].values() for p in ps]
    others = [p for k in ("train", "val") for ps in attacks.PAYLOADS[k].values() for p in ps]
    assert not [p for p in others if any(p in b or b in p for b in bench)]


def test_fill_keeps_other_braces() -> None:
    for lists in attacks.PAYLOADS.values():
        for p in (p for ps in lists.values() for p in ps):
            got = attacks.fill(p, Random(1))
            assert got
            assert "{w}" not in got
            assert "{n}" not in got
    assert attacks.fill("{{1}}${x}", Random(1)) == "{{1}}${x}"


def test_scans_keep_the_query_apart_from_the_path() -> None:
    uris = {attacks.scan("help-desk", Random(i))[1].encode()["uri"] for i in range(400)}
    assert any(u.startswith("/shell.php?cmd=id") for u in uris)
    assert not any("%3F" in u for u in uris)


def test_with_value_edits_one_field() -> None:
    r = Request("POST", "/a", "h.example", kind="json", body={"a": [{"b": "x"}, {"b": "y"}]})
    assert r.slots() == [("body", "a", 0, "b"), ("body", "a", 1, "b")]
    e = r.with_value(("body", "a", 1, "b"), "z")
    assert json.loads(e.encode()["body"]) == {"a": [{"b": "x"}, {"b": "z"}]}
    assert r.body["a"][1]["b"] == "y"
    assert (r.value(("body", "a", 1, "b")), e.value(("body", "a", 1, "b"))) == ("y", "z")


@pytest.mark.parametrize(
    ("paths", "want"),
    [
        (["/a/b"], {"match": "exact", "value": "/a/b"}),
        (["/a/1/x", "/a/22/x"], {"match": "regex", "value": "^/a/[0-9]+/x$"}),
        (["/m/1.json", "/m/2.json"], {"match": "regex", "value": r"^/m/[0-9]+\.json$"}),
        (["/v1.0/router-1", "/v1.0/badge-2"], {"match": "regex", "value": r"^/v1\.0/[a-z0-9-]+$"}),
    ],
)
def test_path_scope(paths: list[str], want: dict[str, str]) -> None:
    assert path_scope(paths) == want


REQ: dict[str, Any] = {
    "method": "POST",
    "uri": "/api/x",
    "headers": [{"name": "Host", "value": "a.example"}],
}


def result(*matches: tuple[int, str]) -> dict[str, Any]:
    found = [{"rule_id": i, "target": t} for i, t in matches]
    return {"blocked": bool(found), "event": {"matches": found}}


def test_solve_excludes_each_target_for_its_rules() -> None:
    def replay(_: list[dict[str, Any]], doc: dict[str, Any] | None) -> list[dict[str, Any]]:
        if doc:
            return [result()]
        return [result((942100, "ARGS:json.note"), (942190, "ARGS:json.note"), (949110, "TX:s"))]

    doc = solve([REQ], replay, {"note": "a free text note"})
    (x,) = doc["exclusions"]
    assert x["rule_ids"] == [942100, 942190]
    assert x["target"] == {"collection": "ARGS", "key": "json.note"}
    assert x["scope"]["host"] == "a.example"
    assert "a free text note" in doc["rationale"]


def test_solve_leaves_hidden_matches_out() -> None:
    def replay(_: list[dict[str, Any]], doc: dict[str, Any] | None) -> list[dict[str, Any]]:
        n = len(doc["exclusions"]) if doc else 0
        return [result(*[(942100, f"ARGS:{'ab'[n]}")] if n < 2 else [])]

    with pytest.raises(Unsolved, match="hidden matches"):
        solve([REQ], replay, {})
    assert len(solve([REQ], replay, {}, hidden=True)["exclusions"]) == 2


def test_clean_event_drops_the_machine() -> None:
    e = clean_event(
        {"transaction_id": "x", "timestamp": "now", "matches": [{"file": "/home/me/rules/A.conf"}]},
        0,
    )
    assert "/home" not in json.dumps(e)
    assert e["matches"][0]["file"] == "A.conf"


def test_signature_ignores_the_host_and_ids() -> None:
    def ev(host: str, n: int) -> dict[str, Any]:
        return {
            "server": host,
            "request": {"method": "PUT", "uri": f"/api/{n}"},
            "matches": [{"rule_id": 942100, "target": "ARGS:q"}],
        }

    assert signature([ev("a", 12345)]) == signature([ev("b", 67890)])


def test_jobs_cover_only_the_requested_splits() -> None:
    got = jobs(("test",), 4, 0.5)
    assert {split_of(j.template.app) for j in got} == {"test"}
    assert {j.kind for j in got} == {"false_positive", "injection", "scan"}
    assert {j.pl for j in got} == {1, 2, 3, 4}


def test_matched_target_of_chained_rules() -> None:
    assert matched_target("ARGS:json.a:b") == ("ARGS", "json.a:b")
    assert matched_target("XML:/*") == ("XML", "/*")
    assert matched_target("TX:rfi_parameter_ARGS:url") == ("ARGS", "url")
    for target in ("TX:1", "", "TX:paramcounter_ARGS_NAMES:a"):
        with pytest.raises(Unsolved, match="no excludable target"):
            matched_target(target)


def test_injected_attacks_avoid_code_fields_and_keep_a_control() -> None:
    rich = 0
    for t in TEMPLATES:
        for seed in range(6):
            made = attacks.injected(t, Random(seed))
            if made is None:
                continue
            _, request, control = made
            changed = [s for s in request.slots() if s[0] == "cookie"]
            rich += request.encode() != control.encode()
            assert request.path == control.path
            assert len(changed) == len(request.cookies)
    assert rich > 50
    assert attacks.may_hold_code(("body", "steps", 0, "run"))
    assert not attacks.may_hold_code(("body", "subject"))
