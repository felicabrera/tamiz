"""Rule-based oracle: the narrowest exclusion that clears a legitimate cluster.

The generator knows the traffic is legitimate, so the decision is given. The
oracle only has to find what to exclude: it replays the requests with the
exclusions found so far, adds what still matches and stops when nothing
blocks. It repeats because a rule reports one match per request on Coraza, so
excluding one argument can reveal another; by default such clusters are left
out, because the events do not show the whole answer. The harness then has to accept the
answer (ADR 0014); nothing here is trusted by itself.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from tamizbench.cluster import is_detection, items

ORACLE_VERSION = "tamizgen-oracle/0.1.0"
MAX_ROUNDS = 8
MAX_IDS = 8  # per exclusion, from the exclusion schema
MAX_EXCLUSIONS = 8

# (requests, exclusion document or None) -> one replay result per request
Replay = Callable[[list[dict[str, Any]], dict[str, Any] | None], list[dict[str, Any]]]

_SEGMENTS = (
    (re.compile(r"[0-9]+"), "[0-9]+"),
    (re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"), "[0-9a-f-]{36}"),
    (re.compile(r"[0-9a-f]{16,}"), "[0-9a-f]+"),
    (re.compile(r"[a-z0-9-]+"), "[a-z0-9-]+"),
)


# Collections an exclusion can name (schemas/exclusion.schema.json), plus the
# method, which is excluded by rule.
_EXCLUDABLE = ("ARGS", "REQUEST_", "FILES", "XML", "QUERY_STRING")

# 931130 copies the argument to TX before its last link, and the ModSecurity
# engines report the variable of the last link: TX:rfi_parameter_ARGS:url.
_RFI = re.compile(r"TX:rfi_parameter_(ARGS:.+)", re.I)


class Unsolved(Exception):
    """The oracle has no answer; the reason is the message."""


def matched_target(target: str) -> tuple[str, str]:
    """(collection, key) of the variable to exclude for a reported target."""
    if m := _RFI.fullmatch(target):
        target = m[1]
    collection, _, key = target.partition(":")
    if not collection.startswith(_EXCLUDABLE):
        # For example TX:1, the capture that the last link of a chain reads.
        raise Unsolved("no excludable target")
    return collection, key


def path_scope(paths: list[str]) -> dict[str, str]:
    """An exact path, or an anchored regex where only identifiers differ."""
    if len(set(paths)) == 1:
        return {"match": "exact", "value": paths[0]}
    split = [p.split("/") for p in paths]
    if len({len(s) for s in split}) != 1:
        raise Unsolved("paths of different depth")
    out: list[str] = []
    for column in zip(*split, strict=True):
        if len(set(column)) == 1:
            out.append(re.escape(column[0]).replace("\\-", "-"))
            continue
        # An identifier with a fixed extension, such as 123.json.
        stems = [c.partition(".") for c in column]
        tail = ""
        if len({t for _, _, t in stems}) == 1 and stems[0][1]:
            tail = re.escape("." + stems[0][2])
            column = tuple(s for s, _, _ in stems)
        shape = next((s for rx, s in _SEGMENTS if all(rx.fullmatch(c) for c in column)), None)
        if shape is None:
            raise Unsolved("path segment without a known shape")
        out.append(shape + tail)
    return {"match": "regex", "value": "^" + "/".join(out) + "$"}


def describe(collection: str, key: str, about: dict[str, str]) -> str:
    """What the matched value is, from the notes of the template."""
    if collection == "XML":
        return about.get("XML", "text inside the XML body")
    for part in (key, *reversed(re.split(r"[.]", key))):
        if part in about:
            return about[part]
    return "an ordinary value of the application"


def document(
    found: dict[tuple[str, str], set[int]], scope: dict[str, Any], about: dict[str, str]
) -> dict[str, Any]:
    exclusions: list[dict[str, Any]] = []
    reasons: list[str] = []
    where = f"{'/'.join(scope['methods'])} {scope['path']['value']}"
    for (collection, key), ids in sorted(found.items()):
        name = f"{collection}:{key}" if key and collection != "XML" else collection
        if collection == "REQUEST_METHOD":
            reasons.append(
                f"The endpoint uses {'/'.join(scope['methods'])} by design, "
                "which the default CRS method policy does not allow."
            )
        else:
            reasons.append(f"{name} carries {describe(collection, key, about)}.")
        ordered = sorted(ids)
        for i in range(0, len(ordered), MAX_IDS):
            x: dict[str, Any] = {"rule_ids": ordered[i : i + MAX_IDS], "scope": scope}
            if collection == "REQUEST_METHOD":
                x["action"] = "remove_rule"
                x["justification"] = f"The method rule is lifted only for {where}."
            else:
                x["action"] = "remove_target"
                x["target"] = {"collection": collection}
                if key and collection != "XML":
                    x["target"]["key"] = key
                x["justification"] = (
                    f"Only {name} on {where} is exempt from these rules; "
                    "they still inspect every other field and endpoint."
                )
            exclusions.append(x)
    if len(exclusions) > MAX_EXCLUSIONS:
        raise Unsolved("too many exclusions")
    return {
        "schema_version": "0.1.0",
        "decision": "false_positive",
        "rationale": "Legitimate traffic. " + " ".join(dict.fromkeys(reasons)),
        "exclusions": exclusions,
    }


def solve(
    requests: list[dict[str, Any]], replay: Replay, about: dict[str, str], hidden: bool = False
) -> dict[str, Any]:
    """The exclusion document that clears the requests.

    Raises Unsolved when the matches an operator is shown are not enough: a
    second field that trips the same rule stays hidden until the first is
    excluded, so nobody could give the full answer from those events.
    """
    scope: dict[str, Any] = {
        "path": path_scope([r["uri"].partition("?")[0] for r in requests]),
        "methods": sorted({r["method"] for r in requests}),
    }
    hosts = {h["value"] for r in requests for h in r["headers"] if h["name"] == "Host"}
    if len(hosts) == 1:
        scope["host"] = hosts.pop()
    found: dict[tuple[str, str], set[int]] = {}
    doc: dict[str, Any] | None = None
    for _ in range(MAX_ROUNDS if hidden else 2):
        results = replay(requests, doc)
        if doc is None and not all(r["blocked"] for r in results):
            raise Unsolved("not blocked")
        if any(r.get("error") for r in results):
            raise Unsolved("replay error")
        blocked = [r for r in results if r["blocked"]]
        if not blocked:
            if doc is None:
                raise Unsolved("no requests")
            return doc
        before = sum(map(len, found.values()))
        for r in blocked:
            event: dict[str, Any] = r.get("event") or {}
            for m in items(event.get("matches")):
                if is_detection(int(m["rule_id"])):
                    where = matched_target(str(m.get("target") or ""))
                    found.setdefault(where, set()).add(int(m["rule_id"]))
        if sum(map(len, found.values())) == before:
            raise Unsolved("still blocked by an excluded target")
        doc = document(found, scope, about)
    raise Unsolved("too many rounds" if hidden else "hidden matches")
