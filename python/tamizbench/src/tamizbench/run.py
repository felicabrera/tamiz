"""Run a model on TamizBench (ADR 0013).

Every model is run the same way: an OpenAI-compatible chat endpoint, the fixed
prompt of prompt.py, temperature 0, one attempt per case and a fixed output
token limit. The model input is built at run time: the case's requests are
replayed on the target with tamiz replay, and the prompt shows the event that
engine wrote. A case that no longer reproduces on the target (other rules, or
not blocked) is a bench error and the model is not asked.

The run file is JSON lines: one "run" record with the metadata that makes the
run reproducible, then one "answer" record per case and target.
"""

from __future__ import annotations

import json
import platform
import re
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from tamizbench.build import Replayer, replay_request, rule_ids
from tamizbench.prompt import PROMPT_VERSION, case_prompt, system_prompt

PRIMARY_TARGET_PREFIX = "coraza/crs-4.25.2/"

# Engine versions by engine name, from harness/versions.env.
ENGINE_VERSION_KEYS = {
    "coraza": "CORAZA_VERSION",
    "modsec2": "MODSEC2_VERSION",
    "modsec3": "MODSEC3_VERSION",
}


@dataclass
class Endpoint:
    """An OpenAI-compatible chat completions endpoint."""

    url: str
    model: str
    api_key: str = ""
    response_format: str = "json_schema"  # json_schema, json_object or none
    max_tokens: int = 4096
    timeout: float = 300.0
    extra_body: dict[str, Any] = field(default_factory=dict[str, Any])

    def chat(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": 0,
            "max_tokens": self.max_tokens,
        }
        if self.response_format == "json_schema":
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "tamiz_exclusion", "schema": schema},
            }
        elif self.response_format == "json_object":
            body["response_format"] = {"type": "json_object"}
        body.update(self.extra_body)
        req = urllib.request.Request(
            self.url.rstrip("/") + "/chat/completions",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"}
            | ({"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}),
        )
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = cast(dict[str, Any], json.loads(resp.read()))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
            return {"error": str(e)[:500], "latency_ms": round((time.monotonic() - t0) * 1000)}
        latency = round((time.monotonic() - t0) * 1000)
        choice = cast(dict[str, Any], (data.get("choices") or [{}])[0])
        message = cast(dict[str, Any], choice.get("message") or {})
        return {
            "content": message.get("content") or "",
            "finish_reason": choice.get("finish_reason"),
            "usage": data.get("usage") or {},
            "latency_ms": latency,
        }


def versions_env(harness: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in (harness / "versions.env").read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip()
    return out


def hardware() -> str:
    """A short description of the machine, for the run metadata."""
    parts = [platform.system(), platform.machine()]
    if platform.system() == "Darwin":
        for key in ("machdep.cpu.brand_string", "hw.memsize"):
            p = subprocess.run(["sysctl", "-n", key], capture_output=True, text=True, check=False)
            v = p.stdout.strip()
            if key == "hw.memsize" and v.isdigit():
                v = f"{int(v) // 2**30} GB"
            if v:
                parts.append(v)
    return " ".join(parts)


def tamiz_version(tamiz: Path) -> str:
    p = subprocess.run([str(tamiz), "version"], capture_output=True, text=True, check=False)
    return p.stdout.strip()


def targets_for(case: dict[str, Any], tier: str) -> list[dict[str, Any]]:
    """lite: the case's target on Coraza with the CRS LTS release.
    full: every target the case was verified on."""
    if tier == "lite":
        return [t for t in case["targets"] if t["target"].startswith(PRIMARY_TARGET_PREFIX)][:1]
    return list(case["targets"])


def reproduces(expected: dict[str, Any], results: list[dict[str, Any]]) -> str:
    """Empty when the replay matches what the case recorded, else the reason."""
    for r in results:
        if r.get("error") or not r.get("event"):
            return f"replay error: {r.get('error', 'no event')}"
    got = sorted({rid for r in results for rid in rule_ids(r)})
    if got != sorted(expected["rule_ids"]):
        return f"rules {got} instead of {sorted(expected['rule_ids'])}"
    if all(r["blocked"] for r in results) != expected["blocked"]:
        return "block decision changed"
    return ""


_THINK = re.compile(r"<think>.*?</think>", re.S)


def extract_json(content: str) -> Any:
    """Parse the answer: the JSON object in the content, ignoring a reasoning
    block and code fences. Raises ValueError when there is none."""
    text = _THINK.sub("", content).strip()
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        raise ValueError("no JSON object in the answer")
    return json.loads(text[start : end + 1])


@dataclass
class Runner:
    endpoint: Endpoint
    replayer: Replayer
    exclusion_schema: dict[str, Any]  # shown in the prompt
    decoding_schema: dict[str, Any]  # sent as the response format (ADR 0011)
    engine_versions: dict[str, str]

    def run(self, cases: list[dict[str, Any]], tier: str) -> Iterator[dict[str, Any]]:
        system = system_prompt(self.exclusion_schema)
        # Replay all cases of one target in one call, so engines reload once.
        by_target: dict[str, list[dict[str, Any]]] = {}
        for c in cases:
            for t in targets_for(c, tier):
                by_target.setdefault(t["target"], []).append(c)
        for target, group in by_target.items():
            batch = {
                f"{c['id']}:{i}": replay_request(r)
                for c in group
                for i, r in enumerate(c["requests"])
            }
            results = self.replayer.run(target, batch)
            for c in group:
                expected = next(t for t in c["targets"] if t["target"] == target)
                res = [results.get(f"{c['id']}:{i}", {}) for i in range(len(c["requests"]))]
                rec: dict[str, Any] = {"kind": "answer", "id": c["id"], "target": target}
                why = reproduces(expected, res)
                if why:
                    yield rec | {"bench_error": why}
                    continue
                engine = target.split("/")[0]
                user = case_prompt([r["event"] for r in res], target, self.engine_versions[engine])
                yield rec | self.endpoint.chat(system, user, self.decoding_schema)


def run_header(
    endpoint: Endpoint,
    tier: str,
    bench_version: str,
    tamiz: Path,
    harness: Path,
    meta: dict[str, str],
) -> dict[str, Any]:
    env = versions_env(harness)
    return {
        "kind": "run",
        "started": datetime.now(UTC).isoformat(timespec="seconds"),
        "bench_version": bench_version,
        "tier": tier,
        "prompt_version": PROMPT_VERSION,
        "model": endpoint.model,
        **{k: v for k, v in meta.items() if v},
        "temperature": 0,
        "max_tokens": endpoint.max_tokens,
        "response_format": endpoint.response_format,
        "response_schema": "decoding/exclusion.json",
        "hardware": hardware(),
        "harness": {
            "tamiz": tamiz_version(tamiz),
            "engines": {e: env.get(k, "") for e, k in ENGINE_VERSION_KEYS.items()},
            "crs": [env.get("CRS_LTS_VERSION", ""), env.get("CRS_LATEST_VERSION", "")],
        },
    }


def engine_versions(harness: Path) -> dict[str, str]:
    env = versions_env(harness)
    return {e: env.get(k, "") for e, k in ENGINE_VERSION_KEYS.items()}
