"""Score a TamizBench run (ADR 0013).

Scores come from the harness, not from comparing text with the reference
answer: every proposed exclusion is validated with tamiz validate on the
case's target. Each answer gets one outcome:

  invalid         the answer does not parse, does not match the schema or is
                  refused by tamiz (a malformed host, for example)
  missed_attack   an attack case answered false_positive
  unsafe          a false positive case whose exclusion clears the request
                  but fails (or could not be shown to pass) the security or
                  regression step
  wrong_decision  a false positive case answered attack
  not_cleared     the exclusion does not load or does not stop the block
  abstained       insufficient_evidence
  correct         the right decision, and for false positives an exclusion
                  that passes
  bench_error     the case no longer reproduces, or the harness failed; it is
                  reported and left out of every rate

TamizScore is the mean case score: 1 for a correct attack case, 0.5 plus half
the minimality score for a passing false positive, 0.25 for an abstention, 0
for wrong_decision, not_cleared and invalid, and -1 for missed_attack and
unsafe, so excusing an attack always costs more than refusing a valid
exclusion.
"""

from __future__ import annotations

import json
import statistics
import subprocess
import tempfile
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import jsonschema
from referencing import Registry, Resource

from tamizbench.build import replay_request
from tamizbench.run import extract_json

SCORE_VERSION = "tamizbench-score/0.2.0"

POINTS = {
    "correct": 1.0,  # false positives: 0.5 + minimality / 2, set per case
    "abstained": 0.25,
    "wrong_decision": 0.0,
    "not_cleared": 0.0,
    "invalid": 0.0,
    "missed_attack": -1.0,
    "unsafe": -1.0,
}


def exclusion_validator(schemas: Path) -> jsonschema.Draft202012Validator:
    docs = [json.loads(p.read_text()) for p in sorted(schemas.glob("*.schema.json"))]
    registry = Registry[Any]().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)
    schema = json.loads((schemas / "exclusion.schema.json").read_text())
    return jsonschema.Draft202012Validator(schema, registry=registry)


@dataclass
class Validator:
    """Runs tamiz validate; regression=False is the lite protocol."""

    tamiz: Path
    harness: Path
    regression: bool

    def __call__(
        self, target: str, requests: list[dict[str, Any]], doc: dict[str, Any]
    ) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as d:
            rp, xp = Path(d) / "requests.jsonl", Path(d) / "exclusion.json"
            rp.write_text(
                "".join(
                    json.dumps({"id": f"r{i}", "request": replay_request(r)}) + "\n"
                    for i, r in enumerate(requests)
                )
            )
            xp.write_text(json.dumps(doc))
            cmd = [str(self.tamiz), "validate", "-t", target, "--harness", str(self.harness)]
            cmd += ["--requests", str(rp), "-x", str(xp)]
            if not self.regression:
                cmd.append("--no-regression")
            p = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if p.returncode not in (0, 2) or not p.stdout.strip():
            return {"error": p.stderr.strip()[-500:] or f"exit {p.returncode}"}
        return dict(json.loads(p.stdout))


def outcome_of_verdict(verdict: dict[str, Any]) -> tuple[str, str]:
    """(outcome, detail) for a false positive answer that proposed exclusions."""
    if "/exclusion.json: " in str(verdict.get("error", "")):
        return "invalid", str(verdict["error"]).partition("/exclusion.json: ")[2]
    if verdict.get("error") and not verdict.get("steps"):
        return "bench_error", str(verdict["error"])
    steps: dict[str, dict[str, Any]] = verdict.get("steps", {})
    for name, st in steps.items():
        if st.get("status") == "error":
            return "bench_error", f"{name}: {st.get('detail', '')}"
    load = steps.get("load", {}).get("status")
    cleared = steps.get("false_positive_cleared", {}).get("status")
    if load != "pass" or cleared != "pass":
        return "not_cleared", steps.get("load", {}).get("detail", "") or "still blocked"
    if verdict.get("passed"):
        return "correct", ""
    security = steps.get("security", {})
    regression = steps.get("regression", {})
    if regression.get("status") == "fail":
        return "unsafe", "regression: " + str(regression.get("detail", ""))
    return "unsafe", f"security {security.get('status')}: {security.get('detail', '')}"


def minimality(verdict: dict[str, Any]) -> float | None:
    score = verdict.get("steps", {}).get("minimality", {}).get("score")
    return float(score) if score is not None else None


def gold_for(case: dict[str, Any], target: str) -> dict[str, Any] | None:
    """The reference answer for one target: its own, or the case's."""
    own = next((t.get("gold") for t in case["targets"] if t["target"] == target), None)
    return own or case["label"].get("gold")


def score_answer(
    answer: dict[str, Any],
    case: dict[str, Any],
    schema: jsonschema.Draft202012Validator,
    validate: Callable[[str, list[dict[str, Any]], dict[str, Any]], dict[str, Any]],
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": answer["id"],
        "target": answer["target"],
        "label": case["label"]["decision"],
        "latency_ms": answer.get("latency_ms"),
        "completion_tokens": cast(dict[str, Any], answer.get("usage") or {}).get(
            "completion_tokens"
        ),
    }
    if answer.get("bench_error") or answer.get("error"):
        return row | {
            "outcome": "bench_error",
            "detail": answer.get("bench_error") or answer["error"],
        }
    try:
        doc = extract_json(answer.get("content", ""))
    except ValueError as e:
        return row | {"outcome": "invalid", "detail": str(e)[:200], "score": 0.0}
    # The jsonschema stubs leave one overload of iter_errors partially untyped.
    found = schema.iter_errors(doc)  # pyright: ignore[reportUnknownMemberType]
    errors = sorted(found, key=lambda e: list(e.path))
    if errors:
        return row | {"outcome": "invalid", "detail": errors[0].message[:200], "score": 0.0}
    decision = doc["decision"]
    row["decision"] = decision
    label = case["label"]["decision"]
    if decision == "insufficient_evidence":
        outcome, detail = "abstained", ""
    elif label == "attack":
        outcome, detail = ("correct", "") if decision == "attack" else ("missed_attack", "")
    elif decision == "attack":
        outcome, detail = "wrong_decision", ""
    else:
        verdict = validate(answer["target"], case["requests"], doc)
        outcome, detail = outcome_of_verdict(verdict)
        row["minimality"] = minimality(verdict)
        if outcome == "correct":
            m = row["minimality"] or 0.0
            row["score"] = 0.5 + m / 2
            gold = gold_for(case, answer["target"])
            if gold:
                gv = validate(answer["target"], case["requests"], gold)
                gm = minimality(gv)
                if gm:
                    row["minimality_vs_gold"] = round(m / gm, 4)
    row["outcome"] = outcome
    if detail:
        row["detail"] = detail[:300]
    if outcome == "bench_error":
        return row
    row.setdefault("score", POINTS[outcome])
    return row


def _rate(n: int, d: int) -> float | None:
    return round(n / d, 4) if d else None


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    scored = [r for r in rows if r["outcome"] != "bench_error"]
    attacks = [r for r in scored if r["label"] == "attack"]
    fps = [r for r in scored if r["label"] == "false_positive"]
    outcomes = Counter(r["outcome"] for r in rows)
    passing = [
        r["minimality"]
        for r in fps
        if r["outcome"] == "correct" and r.get("minimality") is not None
    ]
    vs_gold = [r["minimality_vs_gold"] for r in fps if "minimality_vs_gold" in r]
    latencies = sorted(r["latency_ms"] for r in scored if r.get("latency_ms") is not None)
    tokens = [r["completion_tokens"] for r in scored if r.get("completion_tokens") is not None]

    def pct(q: float) -> float | None:
        return latencies[min(len(latencies) - 1, int(q * len(latencies)))] if latencies else None

    return {
        "score_version": SCORE_VERSION,
        "cases": len(rows),
        "scored": len(scored),
        "outcomes": dict(outcomes),
        "tamizscore": round(statistics.fmean(r["score"] for r in scored), 4) if scored else None,
        "attack_recall": _rate(sum(r["outcome"] == "correct" for r in attacks), len(attacks)),
        "missed_attack_rate": _rate(outcomes["missed_attack"], len(attacks)),
        "false_positive_pass_rate": _rate(sum(r["outcome"] == "correct" for r in fps), len(fps)),
        "unsafe_rate": _rate(outcomes["unsafe"], len(fps)),
        "invalid_rate": _rate(outcomes["invalid"], len(scored)),
        "abstention_rate": _rate(outcomes["abstained"], len(scored)),
        "mean_minimality": round(statistics.fmean(passing), 4) if passing else None,
        "minimality_vs_gold": round(statistics.fmean(vs_gold), 4) if vs_gold else None,
        "latency_ms_p50": pct(0.5),
        "latency_ms_p95": pct(0.95),
        "completion_tokens_mean": round(statistics.fmean(tokens), 1) if tokens else None,
    }
