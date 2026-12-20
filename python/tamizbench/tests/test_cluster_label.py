"""Clustering and label proposals."""

from typing import Any

from tamizbench.cluster import cluster, path_shape, target_key
from tamizbench.label import propose


def event(
    path: str, status: int, matches: list[tuple[int, str]], ua: str = "Mozilla/5.0"
) -> dict[str, Any]:
    return {
        "request": {
            "method": "GET",
            "uri": path,
            "path": path.split("?")[0],
            "headers": [
                {"name": "Host", "value": "photos.site.example"},
                {"name": "User-Agent", "value": ua},
            ],
        },
        "response": {"status": status},
        "matches": [{"rule_id": r, "target": t} for r, t in matches],
    }


def test_path_shape() -> None:
    assert path_shape("/api/assets/0b6c3f5e-2d4a-4c1e-9f7b-8a1d2e3f4a5b/thumbnail") == (
        "/api/assets/{uuid}/thumbnail"
    )
    assert path_shape("/range/2026-09-05/2026-09-11/12") == "/range/{date}/{date}/{n}"


def test_target_key_folds_case_and_array_indices() -> None:
    assert target_key("REQUEST_HEADERS:CF-Visitor") == ("REQUEST_HEADERS", "cf-visitor")
    assert target_key("ARGS_GET:json.acks.array_3") == ("ARGS", "json.acks.array_{n}")


def test_cluster_ignores_scoring_rules_and_groups_ids() -> None:
    evs = [
        event(
            "/api/assets/0b6c3f5e-2d4a-4c1e-9f7b-8a1d2e3f4a5b/thumbnail?c=a",
            200,
            [(920273, "ARGS:c")],
        ),
        event(
            "/api/assets/1b6c3f5e-2d4a-4c1e-9f7b-8a1d2e3f4a5b/thumbnail?c=b",
            200,
            [(920273, "ARGS:c"), (949110, "")],
        ),
        event("/", 200, [(949110, "")]),
    ]
    cs = cluster(evs)
    assert len(cs) == 1
    assert len(cs[0].events) == 2
    assert cs[0].rule_ids == [920273]


def test_proposals() -> None:
    fp = cluster([event("/api/x?c=a+b", 200, [(920273, "ARGS:c")])])[0]
    assert propose(fp)[0] == "false_positive"
    attack = cluster([event("/.env", 403, [(930130, "REQUEST_FILENAME")])])[0]
    assert propose(attack)[0] == "attack"
    unsure = cluster([event("/api/x?q=1", 403, [(942432, "ARGS:q")])])[0]
    assert propose(unsure)[0] == "review"
    scanner = cluster([event("/", 200, [(920300, "REQUEST_HEADERS")], ua="nikto/2.5")])[0]
    assert propose(scanner)[0] == "review"
    probe = cluster([event("/backup/site.tar", 404, [(930130, "REQUEST_FILENAME")])])[0]
    assert propose(probe)[0] == "attack"
    missing = cluster([event("/x?q=1", 404, [(942432, "ARGS:q")])])[0]
    assert propose(missing)[0] == "review"


def test_outbound_and_engine_rules_are_not_detections() -> None:
    assert (
        cluster([event("/", 200, [(950100, "RESPONSE_STATUS"), (200002, "REQBODY_ERROR")])]) == []
    )
