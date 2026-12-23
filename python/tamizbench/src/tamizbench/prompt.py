"""The fixed TamizBench prompt (ADR 0013).

The prompt is versioned with the benchmark: changing the wording, the event
fields shown or their order changes PROMPT_VERSION, and scores from different
prompt versions are not comparable. internal/analyze/prompt.go builds the same
text for the CLI; internal/analyze/testdata/prompt.txt is checked against both.
"""

from __future__ import annotations

import json
import re
from typing import Any, cast

from tamizbench.cluster import is_detection, items

PROMPT_VERSION = "tamizbench-prompt/0.2.0"

# Limits of the prompt, in characters. Longer texts are cut and say so.
MAX_VALUE = 300
MAX_FIELD = 1000
MAX_BODY = 4000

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


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return f"{text[:limit]}[... {len(text) - limit} more characters]"


def _http(req: dict[str, Any]) -> str:
    lines = [f"{req['method']} {_clip(req['uri'], MAX_FIELD)} {req.get('protocol') or 'HTTP/1.1'}"]
    lines += [f"{h['name']}: {_clip(h['value'], MAX_FIELD)}" for h in items(req.get("headers"))]
    body = str(req.get("body") or "")
    if body:
        lines += ["", _clip(body, MAX_BODY)]
    return "\n".join(lines)


def _fence(text: str) -> str:
    """A code fence longer than any run of backticks in the text, so that a
    request cannot close it."""
    return "`" * max(3, 1 + max(map(len, re.findall("`+", text)), default=0))


def _match(m: dict[str, Any]) -> str:
    value = m.get("matched_value") or m.get("data") or ""
    parts = [
        f"- {m['rule_id']}",
        f"[{m.get('severity', '')}, PL{m.get('paranoia_level', '?')}]",
        json.dumps(m.get("msg", "")),
    ]
    if m.get("target"):
        parts.append(f"target {json.dumps(m['target'])}")
    if value:
        parts.append(f"value {json.dumps(str(value)[:MAX_VALUE])}")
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
        text = _http(e["request"])
        fence = _fence(text)
        title = f"Request {i + 1}" if len(events) > 1 else "Request"
        out += [
            "",
            f"{title} (blocked with status {status}):",
            f"{fence}http",
            text,
            fence,
            "Matched rules:",
            *[_match(m) for m in detections],
        ]
    return "\n".join(out)
