"""Group audit events into clusters of identical behavior.

A cluster is one host, method and path shape with the same set of detection
matches (rule and target). The model is asked about clusters, not requests,
so the benchmark has one case per cluster.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_HEX = re.compile(r"^[0-9a-fA-F]{16,}$")
_NUM = re.compile(r"^\d+$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ARRAY = re.compile(r"array_\d+")


def items(value: Any) -> list[dict[str, Any]]:
    """A JSON array of objects, or an empty list."""
    return cast(list[dict[str, Any]], value or [])


def is_detection(rule_id: int) -> bool:
    """An inbound CRS detection rule. Initialization (90x), scoring (949),
    outbound (95x) and correlation (98x) rules, and rules outside the CRS id
    range, are not what an inbound exclusion targets."""
    return 911000 <= rule_id <= 944999


def path_shape(path: str) -> str:
    """Replace identifiers in path segments with placeholders."""
    out: list[str] = []
    for seg in path.split("/"):
        if _UUID.fullmatch(seg):
            out.append("{uuid}")
        elif _DATE.match(seg):
            out.append("{date}")
        elif _NUM.match(seg):
            out.append("{n}")
        elif _HEX.match(seg):
            out.append("{hex}")
        else:
            out.append(seg)
    return "/".join(out)


def target_key(target: str) -> tuple[str, str]:
    """(collection, key) with header and cookie keys lowercased and JSON
    array indices folded."""
    collection, _, key = target.partition(":")
    if collection.startswith(("REQUEST_HEADERS", "REQUEST_COOKIES")):
        key = key.lower()
    if collection in ("ARGS_GET", "ARGS_POST"):
        collection = "ARGS"
    if collection in ("ARGS_GET_NAMES", "ARGS_POST_NAMES"):
        collection = "ARGS_NAMES"
    return collection, _ARRAY.sub("array_{n}", key)


def detections(event: dict[str, Any]) -> frozenset[tuple[int, str, str]]:
    out: set[tuple[int, str, str]] = set()
    for m in items(event.get("matches")):
        rid = int(m["rule_id"])
        if is_detection(rid):
            c, k = target_key(m.get("target") or "")
            out.add((rid, c, k))
    return frozenset(out)


def header(req: dict[str, Any], name: str) -> str:
    for h in items(req.get("headers")):
        if str(h["name"]).lower() == name:
            return str(h["value"])
    return ""


@dataclass
class Cluster:
    host: str
    method: str
    shape: str
    matches: frozenset[tuple[int, str, str]]
    events: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])

    @property
    def key(self) -> str:
        m = ",".join(f"{r}@{c}:{k}" for r, c, k in sorted(self.matches))
        return f"{self.host} {self.method} {self.shape} {m}"

    @property
    def rule_ids(self) -> list[int]:
        return sorted({r for r, _, _ in self.matches})

    def share(self, pred: Callable[[int], bool]) -> float:
        """Share of events whose production response status satisfies pred."""
        return sum(1 for e in self.events if pred(status(e))) / len(self.events)

    def blocked_share(self) -> float:
        return self.share(lambda s: s == 403)


def status(event: dict[str, Any]) -> int:
    resp = cast(dict[str, Any], event.get("response") or {})
    return int(resp.get("status") or 0)


def read_events(paths: Iterable[Path]) -> Iterator[dict[str, Any]]:
    for p in paths:
        with p.open() as f:
            for line in f:
                if line.strip():
                    yield json.loads(line)


def cluster(events: Iterable[dict[str, Any]]) -> list[Cluster]:
    by_key: dict[tuple[str, str, str, frozenset[tuple[int, str, str]]], Cluster] = {}
    for e in events:
        m = detections(e)
        if not m:
            continue
        req = e["request"]
        host = header(req, "host").lower().split(":")[0]
        k = (host, req["method"], path_shape(req.get("path") or req["uri"].split("?")[0]), m)
        c = by_key.get(k)
        if c is None:
            c = by_key[k] = Cluster(host=k[0], method=k[1], shape=k[2], matches=m)
        c.events.append(e)
    return sorted(by_key.values(), key=lambda c: (-len(c.events), c.key))
