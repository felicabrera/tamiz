"""The fixed TamizBench prompt (ADR 0013).

The prompt is versioned with the benchmark: changing the wording, the event
fields shown or their order changes PROMPT_VERSION, and scores from different
prompt versions are not comparable.
"""

from __future__ import annotations

import json
from typing import Any, cast

from tamizbench.cluster import is_detection, items

PROMPT_VERSION = "tamizbench-prompt/0.1.0"

SYSTEM = "\n".join(
    [
        "You are Tamiz, an assistant that tunes web application firewalls running the OWASP"
        " Core Rule Set (CRS).",
        "",
        "You receive one request that CRS blocked: the HTTP request, the engine and CRS"
        " versions, the paranoia level, and the CRS rules it matched.",
        "",
        "Decide:",
        "- false_positive: legitimate traffic that CRS blocked by mistake.",
        "- attack: an attack, an exploit attempt or a scan for vulnerable files or endpoints.",
        "- insufficient_evidence: the event does not allow a decision.",
        "",
        "For false_positive, propose the narrowest exclusions that let this request through"
        " and keep CRS protecting everything else:",
        "- Prefer remove_target: one target (collection and key) of the matched rules.",
        "- Scope each exclusion to the request path and method, and to the host when one is given.",
        "- Use remove_rule, whole collections, regular expressions or global scope only when"
        " nothing narrower works.",
        "",
        "For attack and insufficient_evidence, return an empty exclusions list.",
        "",
        "Answer with one JSON object that follows this JSON Schema, and nothing else:",
        "",
    ]
)


def system_prompt(exclusion_schema: dict[str, Any]) -> str:
    return SYSTEM + json.dumps(exclusion_schema, separators=(",", ":"))


def _http(req: dict[str, Any]) -> str:
    lines = [f"{req['method']} {req['uri']} {req.get('protocol') or 'HTTP/1.1'}"]
    lines += [f"{h['name']}: {h['value']}" for h in items(req.get("headers"))]
    body = str(req.get("body") or "")
    if body:
        lines += ["", body]
    return "\n".join(lines)


def _match(m: dict[str, Any]) -> str:
    value = m.get("matched_value") or m.get("data") or ""
    parts = [
        f"- {m['rule_id']}",
        f"[{m.get('severity', '')}, PL{m.get('paranoia_level', '?')}]",
        json.dumps(m.get("msg", "")),
    ]
    if m.get("target"):
        parts.append(f"target {m['target']}")
    if value:
        parts.append(f"value {json.dumps(str(value)[:300])}")
    return " ".join(parts)


def case_prompt(events: list[dict[str, Any]], target: str, engine_version: str) -> str:
    """The user message for one case on one target.

    events: the audit events the engine wrote when the case's requests were
    replayed on the target. Only detection rules are listed; the anomaly
    scoring and reporting rules add nothing the model can exclude.
    """
    engine, crs, pl = target.split("/")
    out = [
        f"Engine: {engine} {engine_version}",
        f"CRS: {crs.removeprefix('crs-')}, paranoia level {pl.removeprefix('pl')}",
    ]
    for i, e in enumerate(events):
        status = cast(dict[str, Any], e.get("response") or {}).get("status", "")
        detections = [m for m in items(e.get("matches")) if is_detection(int(m["rule_id"]))]
        title = f"Request {i + 1}" if len(events) > 1 else "Request"
        out += [
            "",
            f"{title} (blocked with status {status}):",
            "```http",
            _http(e["request"]),
            "```",
            "Matched rules:",
            *[_match(m) for m in detections],
        ]
    return "\n".join(out)
