"""Build TamizBench cases from clustered production events.

For each cluster, one representative request is sanitized, and both
the original and the sanitized request are replayed with tamiz replay on
plain CRS. A case is kept only when the sanitized request produces the same
detections (rule and target) and the same block decision as the original on
a target, and when the leak check finds no original value in it.

The result is a candidate: a case without a label. The operator labels the
candidates chosen by selection (see selection.py) before any is published.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tamiz_contracts import SCHEMA_VERSIONS

from tamizbench.cluster import Cluster, detections, is_detection
from tamizbench.label import propose
from tamizbench.sanitize import VERSION as SANITIZER_VERSION
from tamizbench.sanitize import Sanitizer, leaks

BUILDER_VERSION = "tamizbench-builder/0.1.0"
CASE_SCHEMA_VERSION = SCHEMA_VERSIONS["case"]

# The CRS release lite cases are verified on (the LTS line, ADR 0013).
PRIMARY_CRS = "4.25.2"
CRS_RELEASES = ("4.25.2", "4.31.0")


@dataclass
class Replayer:
    """Runs tamiz replay and returns one result per request id."""

    tamiz: Path
    harness: Path

    def run(
        self,
        target: str,
        requests: dict[str, dict[str, Any]],
        exclusion: dict[str, Any] | None = None,
    ) -> dict[str, dict[str, Any]]:
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as f:
            for rid, req in requests.items():
                f.write(json.dumps({"id": rid, "request": req}) + "\n")
            name = f.name
        cmd = [str(self.tamiz), "replay", "-t", target, "--harness", str(self.harness), name]
        doc = Path(name + ".exclusion.json")
        try:
            if exclusion is not None:
                doc.write_text(json.dumps(exclusion))
                cmd += ["-x", str(doc)]
            p = subprocess.run(cmd, capture_output=True, text=True, check=False)
        finally:
            Path(name).unlink(missing_ok=True)
            doc.unlink(missing_ok=True)
        if p.returncode not in (0, 2):
            raise RuntimeError(f"tamiz replay {target}: {p.stderr.strip()}")
        out: dict[str, dict[str, Any]] = {}
        for line in p.stdout.splitlines():
            r = json.loads(line)
            out[r["id"]] = r
        return out


@dataclass
class Outcome:
    case: dict[str, Any] | None = None
    reason: str = ""
    targets_checked: list[str] = field(default_factory=list[str])


def tiers(targets: list[dict[str, Any]]) -> list[str]:
    """lite: verified on Coraza with the LTS CRS; full: verified on every
    engine (ADR 0013)."""
    names = [t["target"] for t in targets]
    out: list[str] = []
    if any(n.startswith(f"coraza/crs-{PRIMARY_CRS}/") for n in names):
        out.append("lite")
    if all(any(n.startswith(e + "/") for n in names) for e in ("coraza", "modsec2", "modsec3")):
        out.append("full")
    return out


def case_id(key: bytes, cluster_key: str) -> str:
    return "tb-" + hmac.new(key, cluster_key.encode(), hashlib.sha256).hexdigest()[:12]


def to_case_request(req: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"method": req["method"], "uri": req["uri"]}
    if req.get("headers"):
        out["headers"] = [{"name": h["name"], "value": h["value"]} for h in req["headers"]]
    if req.get("body"):
        out["body"] = req["body"]
    if req.get("protocol") == "HTTP/1.0":
        out["version"] = "HTTP/1.0"
    return out


def replay_request(req: dict[str, Any]) -> dict[str, Any]:
    """Case request to the request shape tamiz replay reads."""
    out = dict(req)
    if "version" in out:
        out["protocol"] = out.pop("version")
    return out


def same_behavior(a: dict[str, Any] | None, b: dict[str, Any] | None) -> bool:
    if (
        not a
        or not b
        or a.get("error")
        or b.get("error")
        or not a.get("event")
        or not b.get("event")
    ):
        return False
    da, db = detections(a["event"]), detections(b["event"])
    return bool(da) and da == db and a["blocked"] == b["blocked"]


def rule_ids(result: dict[str, Any]) -> list[int]:
    return sorted({int(r) for r in result["rule_ids"] if is_detection(int(r))})


def build(
    clusters: list[Cluster],
    sanitizer: Sanitizer,
    replayer: Replayer,
    apps: dict[str, str],
    engines: tuple[str, ...] = ("coraza",),
    min_events: int = 1,
    notes: str = "",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (candidates, rejected, cluster rows).

    notes: description of the source (engine, CRS version and audit log
    settings), written to each candidate's provenance.
    """
    today = datetime.now(UTC).date().isoformat()
    review: list[dict[str, Any]] = []
    selected: list[tuple[str, Cluster, dict[str, Any], dict[str, Any]]] = []
    for c in clusters:
        cid = case_id(sanitizer.key, c.key)
        proposal, reasons = propose(c)
        rep = c.events[-1]
        original = to_case_request(rep["request"])
        clean = sanitizer.request(original, {(col, k) for _, col, k in c.matches})
        review.append(
            {
                "id": cid,
                "proposal": proposal,
                "reasons": " ".join(reasons),
                "events": len(c.events),
                "blocked_share": round(c.blocked_share(), 2),
                "host": c.host,
                "method": c.method,
                "path_shape": c.shape,
                "detections": " ".join(f"{r}@{col}:{k}" for r, col, k in sorted(c.matches)),
                "sanitized_uri": clean["uri"][:300],
            }
        )
        if len(c.events) >= min_events:
            selected.append((cid, c, original, clean))

    targets = [
        f"{engine}/crs-{crs}/pl{pl}"
        for engine in engines
        for crs in CRS_RELEASES
        for pl in (1, 2, 3, 4)
    ]
    results: dict[str, dict[str, dict[str, Any]]] = {}
    for t in targets:
        batch: dict[str, dict[str, Any]] = {}
        for cid, _, original, clean in selected:
            batch[cid + ":orig"] = replay_request(original)
            batch[cid + ":clean"] = replay_request(clean)
        results[t] = replayer.run(t, batch) if batch else {}

    cases: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    sensitive = set(sanitizer.replaced) | set(sanitizer.hosts)
    for cid, c, _, clean in selected:
        ok_targets: list[dict[str, Any]] = []
        for t in targets:
            o, s = results[t].get(cid + ":orig"), results[t].get(cid + ":clean")
            if s and same_behavior(o, s) and s["blocked"]:
                ok_targets.append({"target": t, "blocked": True, "rule_ids": rule_ids(s)})
        primary = [t for t in ok_targets if t["target"].startswith(f"coraza/crs-{PRIMARY_CRS}/")]
        if not primary:
            rejected.append(
                {"id": cid, "reason": "does not reproduce and block on the primary target"}
            )
            continue
        pl = min(int(t["target"][-1]) for t in primary)
        chosen = [t for t in ok_targets if t["target"].endswith(f"/pl{pl}")]
        case: dict[str, Any] = {
            "schema_version": CASE_SCHEMA_VERSION,
            "id": cid,
            "tiers": tiers(chosen),
            "requests": [clean],
            "targets": chosen,
            "provenance": {
                "source": "owned-production",
                "created": today,
                "sanitizer": SANITIZER_VERSION,
                "builder": BUILDER_VERSION,
            },
        }
        if notes:
            case["provenance"]["notes"] = notes
        app = apps.get(c.host)
        if app:
            case["app"] = app
        found = leaks(json.dumps(case), sensitive, sanitizer.brands)
        if found:
            rejected.append({"id": cid, "reason": "leak check", "count": len(found)})
            continue
        cases.append(case)
    return cases, rejected, review
