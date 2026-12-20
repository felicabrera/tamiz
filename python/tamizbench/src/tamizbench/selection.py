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


def labeled(selected: list[dict[str, Any]], decisions: dict[str, str]) -> list[dict[str, Any]]:
    """Selected cases with an operator decision, labeled with it."""
    out: list[dict[str, Any]] = []
    for case in selected:
        d = decisions.get(case["id"], "")
        if d in ("false_positive", "attack"):
            out.append({**case, "label": {"decision": d}})
    return out
