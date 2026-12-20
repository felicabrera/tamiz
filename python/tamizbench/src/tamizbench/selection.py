"""Pick a diverse subset of verified cases for review and publication.

Production traffic repeats: hundreds of clusters differ only by host or path
but trip the same rules on the same variable. The benchmark keeps one case per
proposal, application and detection set, and caps how many cases share a rule
set, so no single false positive dominates the score.

The operator labels the selected cases in review.csv. Only cases with a
decision in that sheet are written to bench.jsonl; a decision of "skip" drops
a case.
"""

from __future__ import annotations

import csv
from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote

DECISIONS = ("false_positive", "attack", "skip")


def read_csv(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def select(
    cases: list[dict[str, Any]],
    clusters: dict[str, dict[str, str]],
    per_rules: dict[str, int],
) -> list[dict[str, Any]]:
    """Return the selected cases, most frequent clusters first.

    per_rules: maximum cases per rule set, by proposal.
    """
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    for case in cases:
        info = clusters[case["id"]]
        key = (info["proposal"], case.get("app", ""), info["detections"])
        best = groups.get(key)
        if best is None or int(info["events"]) > int(clusters[best["id"]]["events"]):
            groups[key] = case
    ordered = sorted(groups.values(), key=lambda c: -int(clusters[c["id"]]["events"]))
    taken: dict[tuple[str, tuple[int, ...]], int] = defaultdict(int)
    out: list[dict[str, Any]] = []
    for case in ordered:
        proposal = clusters[case["id"]]["proposal"]
        rules = tuple(case["targets"][0]["rule_ids"])
        if taken[(proposal, rules)] >= per_rules.get(proposal, 0):
            continue
        taken[(proposal, rules)] += 1
        out.append(case)
    return out


def matched_values(req: dict[str, Any], detections: str) -> str:
    """The (sanitized) values of the variables the rules matched, for review."""
    path, _, query = req["uri"].partition("?")
    args = dict(parse_qsl(query, keep_blank_values=True))
    args = {k.lower(): v for k, v in args.items()}
    headers = {h["name"].lower(): h["value"] for h in req.get("headers", [])}
    out: list[str] = []
    for d in sorted(set(detections.split())):
        _, _, var = d.partition("@")
        collection, _, key = var.partition(":")
        key = key.lower()
        if collection == "ARGS" and key in args:
            value = args[key]
        elif collection == "REQUEST_HEADERS" and key in headers:
            value = headers[key]
        elif collection in ("REQUEST_FILENAME", "REQUEST_BASENAME", "REQUEST_URI"):
            value = unquote(path)
        else:
            continue
        out.append(f"{var}={value[:120]}")
    return " | ".join(dict.fromkeys(out))


def review_rows(
    selected: list[dict[str, Any]],
    clusters: dict[str, dict[str, str]],
    previous: dict[str, str],
) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for case in selected:
        info = clusters[case["id"]]
        req = case["requests"][0]
        agent = next(
            (h["value"] for h in req.get("headers", []) if h["name"].lower() == "user-agent"), ""
        )
        rows.append(
            {
                "id": case["id"],
                "proposal": info["proposal"],
                "decision": previous.get(case["id"], ""),
                "reasons": info["reasons"],
                "events": info["events"],
                "app": case.get("app", ""),
                "pl": case["targets"][0]["target"].rsplit("/pl", 1)[1],
                "detections": info["detections"],
                "matched": matched_values(req, info["detections"]),
                "host": info["host"],
                "method": req["method"],
                "uri": req["uri"][:300],
                "user_agent": agent[:120],
            }
        )
    return rows


def balance(cases: list[dict[str, Any]], max_attack_share: float) -> list[dict[str, Any]]:
    """Keep every false positive and at most max_attack_share attacks overall.

    Attacks are taken round robin over their rule sets, so the kept ones are
    as varied as possible; within a rule set the input order decides.
    """
    fps = [c for c in cases if c["label"]["decision"] == "false_positive"]
    attacks = [c for c in cases if c["label"]["decision"] == "attack"]
    limit = (
        int(len(fps) * max_attack_share / (1 - max_attack_share))
        if max_attack_share < 1
        else len(attacks)
    )
    by_rules: dict[tuple[int, ...], list[dict[str, Any]]] = defaultdict(list)
    for c in attacks:
        by_rules[tuple(c["targets"][0]["rule_ids"])].append(c)
    kept: list[dict[str, Any]] = []
    while len(kept) < min(limit, len(attacks)):
        for group in by_rules.values():
            if group and len(kept) < limit:
                kept.append(group.pop(0))
    ids = {c["id"] for c in fps} | {c["id"] for c in kept}
    return [c for c in cases if c["id"] in ids]


def labeled(
    selected: list[dict[str, Any]],
    decisions: dict[str, str],
    golds: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Selected cases with an operator decision, labeled with it.

    golds: reference exclusions by case id ({"gold": ..., "gold_source": ...}),
    attached to false positive cases only.
    """
    out: list[dict[str, Any]] = []
    for case in selected:
        d = decisions.get(case["id"], "")
        if d not in ("false_positive", "attack"):
            continue
        label: dict[str, Any] = {"decision": d}
        g = (golds or {}).get(case["id"])
        if g and d == "false_positive":
            label["gold"] = g["gold"]
            label["gold_source"] = g["gold_source"]
        out.append({**case, "label": label})
    return out
