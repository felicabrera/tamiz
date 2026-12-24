"""Builds dataset examples and synthetic bench cases (ADR 0014)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date
from random import Random
from typing import Any

from tamiz_contracts import SCHEMA_VERSIONS
from tamizbench.build import Replayer, rule_ids, to_case_request
from tamizbench.cluster import detections, is_detection, items, path_shape
from tamizbench.score import Validator

from tamizgen import __version__, attacks
from tamizgen.apps import TEMPLATES, Template, split_of
from tamizgen.oracle import ORACLE_VERSION, Unsolved, solve

GENERATOR = f"tamizgen/{__version__}"
STABLE_REPLAYS = 3
EPOCH = "2026-01-01T00:00:00Z"

Signature = tuple[Any, ...]


class Rejected(Exception):
    """The cluster gives no example; the message is the reason."""


@dataclass(frozen=True)
class Job:
    kind: str  # false_positive, injection or scan
    template: Template
    seed: int
    pl: int

    @property
    def rng(self) -> Random:
        return Random(f"{self.kind}:{self.template.id}:{self.seed}")

    @property
    def seed_name(self) -> str:
        return f"{self.kind}:{self.seed}:pl{self.pl}"


@dataclass
class Labeled:
    job: Job
    target: str
    template: str
    requests: list[dict[str, Any]]
    results: list[dict[str, Any]]
    answer: dict[str, Any]
    verdict: dict[str, Any] | None = None
    golds: dict[str, dict[str, Any]] = field(default_factory=dict[str, dict[str, Any]])


def jobs(splits: Iterable[str], per_template: int, attack_share: float) -> list[Job]:
    """Jobs in a fixed order; paranoia levels rotate over the seeds."""
    wanted = set(splits)
    out: list[Job] = []
    for i, tpl in enumerate(t for t in TEMPLATES if split_of(t.app) in wanted):
        for s in range(per_template):
            out.append(Job("false_positive", tpl, s, 1 + (s + i) % 4))
        attack_count = round(per_template * attack_share / (1 - attack_share))
        for s in range(attack_count):
            kind = "scan" if s % 4 == 3 else "injection"
            out.append(Job(kind, tpl, s, 1 + (s + i) % 4))
    return out


def signature(events: list[dict[str, Any]]) -> Signature:
    """What makes two clusters the same finding: rules on targets, method and
    path shape. The application and the values do not count."""
    found = sorted({d for e in events for d in detections(e)})
    req = events[0]["request"]
    path = str(req.get("path") or req["uri"].partition("?")[0])
    return (tuple(found), req["method"], path_shape(path))


def clean_event(event: dict[str, Any], n: int) -> dict[str, Any]:
    """Remove what belongs to the generating machine, not to the request."""
    e: dict[str, Any] = json.loads(json.dumps(event))
    e["transaction_id"] = f"request-{n + 1}"
    e["timestamp"] = EPOCH
    for m in items(e.get("matches")):
        if m.get("file"):
            m["file"] = str(m["file"]).rpartition("/")[2]
    return e


def _found(result: dict[str, Any]) -> frozenset[tuple[int, str, str]]:
    return detections(result["event"]) if result.get("event") else frozenset()


@dataclass
class Labeler:
    replayer: Replayer
    validator: Validator
    crs: str = "4.25.2"

    def replay(
        self, target: str, requests: list[dict[str, Any]], doc: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        got = self.replayer.run(target, {f"r{i}": r for i, r in enumerate(requests)}, doc)
        return [got[f"r{i}"] for i in range(len(requests))]

    def label(self, job: Job, engine: str = "coraza") -> Labeled:
        target = f"{engine}/crs-{self.crs}/pl{job.pl}"
        if job.kind == "false_positive":
            return self.false_positive(job, target)
        return self.attack(job, target)

    def false_positive(self, job: Job, target: str) -> Labeled:
        requests = [r.encode() for r in job.template.cluster(job.rng)]
        results = self.stable(target, requests)
        kept = [(q, r) for q, r in zip(requests, results, strict=True) if r["blocked"]]
        if not kept:
            raise Rejected("not blocked")
        requests, results = [q for q, _ in kept], [r for _, r in kept]
        answer, verdict = self.gold(target, requests, results, job.template.about)
        return Labeled(job, target, job.template.id, requests, results, answer, verdict)

    def gold(
        self,
        target: str,
        requests: list[dict[str, Any]],
        results: list[dict[str, Any]],
        about: dict[str, str],
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """The oracle's answer, accepted by the harness. results: the requests
        replayed on plain CRS."""

        def replay(rs: list[dict[str, Any]], doc: dict[str, Any] | None) -> list[dict[str, Any]]:
            return self.replay(target, rs, doc) if doc else results

        try:
            answer = solve(requests, replay, about)
        except Unsolved as e:
            raise Rejected(str(e)) from e
        except RuntimeError as e:  # the renderer refused the document
            raise Rejected("not renderable") from e
        verdict = self.validator(target, requests, answer)
        if not verdict.get("passed"):
            steps: dict[str, Any] = verdict.get("steps") or {}
            bad = [k for k, s in steps.items() if s.get("status") not in ("pass", "skipped")]
            raise Rejected("harness: " + (",".join(bad) or "security skipped"))
        return answer, verdict

    def stable(self, target: str, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Replay the requests several times and require the same matches."""
        n = len(requests)
        got = self.replay(target, requests * STABLE_REPLAYS)
        for i, r in enumerate(got):
            if r.get("error") or (not r.get("event") and r["blocked"]):
                raise Rejected("replay error")
            same = got[i % n]
            if _found(r) != _found(same) or r["blocked"] != same["blocked"]:
                raise Rejected("hidden matches")
        return got[:n]

    def attack_replays(
        self, target: str, request: dict[str, Any], control: dict[str, Any]
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        got = self.replay(target, [request] * STABLE_REPLAYS + [control])
        for r in got:
            if not r["blocked"] or not r.get("event"):
                raise Rejected("attack not blocked")
        if len({tuple(rule_ids(r)) for r in got[:-1]}) != 1:
            raise Rejected("hidden matches")
        return got[:1], got[-1]

    def attack(self, job: Job, target: str) -> Labeled:
        r = job.rng
        made = (
            attacks.scan(job.template.app, r)
            if job.kind == "scan"
            else attacks.injected(job.template, r)
        )
        if made is None:
            raise Rejected("no field to inject")
        family, request, control = made
        requests = [request.encode()]
        # The rules must repeat; the field each one names may change.
        results, checked = self.attack_replays(target, requests[0], control.encode())
        found = [
            m
            for m in items(checked["event"].get("matches"))
            if is_detection(int(m["rule_id"])) and int(m["rule_id"]) >= 913000
        ]
        # The method rule alone says nothing about the attack.
        evidence = [
            m
            for m in found
            if job.kind == "scan" or str(m.get("target", "")).startswith(("ARGS", "XML", "TX:"))
        ]
        if not evidence:
            raise Rejected("attack without evidence")
        what = {
            "scan": "The request asks for a file or endpoint that scanners probe for",
            "sqli": "A field carries a SQL injection payload",
            "xss": "A field carries a script injection payload",
            "rce": "A field carries an operating system command injection",
            "lfi": "A field carries a path to a system file",
            "rfi": "A field points the server to a remote file or an internal address",
            "php": "A field carries PHP code or a PHP stream wrapper",
            "ssti": "A field carries a template injection",
            "node": "A field carries a server-side JavaScript injection",
            "java": "A field carries a Java expression or lookup injection",
            "nosql": "A field carries a NoSQL operator injection",
            "ldap": "A field carries an LDAP filter injection",
            "crlf": "A field carries a header injection",
        }[family]
        where = next((str(m["target"]) for m in evidence if m.get("target")), "")
        answer: dict[str, Any] = {
            "schema_version": SCHEMA_VERSIONS["exclusion"],
            "decision": "attack",
            "rationale": what + (f" ({where})" if where else "") + ". It must stay blocked.",
            "exclusions": [],
        }
        return Labeled(job, target, f"attack/{family}", requests, results, answer)


def example(x: Labeled, split: str, today: date, versions: dict[str, str]) -> dict[str, Any]:
    events = [clean_event(r["event"], i) for i, r in enumerate(x.results)]
    requests = [to_case_request(r) for r in x.requests]
    provenance: dict[str, Any] = {
        "generator": GENERATOR,
        "template": x.template if x.job.kind == "scan" else x.job.template.id,
        "seed": x.job.seed_name,
        "created": today.isoformat(),
        "engine_version": versions[x.target.partition("/")[0]],
        "label_source": {"kind": "construction", "name": GENERATOR},
    }
    if x.verdict is not None:
        score = x.verdict["steps"]["minimality"]["score"]
        provenance["label_source"] = {"kind": "oracle", "name": ORACLE_VERSION}
        provenance["verdict"] = {
            "harness_version": x.verdict["harness_version"],
            "passed": True,
            "minimality": round(float(score), 4),
        }
    digest = hashlib.sha256(json.dumps([x.target, requests], sort_keys=True).encode())
    return {
        "schema_version": SCHEMA_VERSIONS["example"],
        "id": "tz-" + digest.hexdigest()[:16],
        "split": split,
        "app": x.job.template.app,
        "target": x.target,
        "requests": requests,
        "events": events,
        "answer": x.answer,
        "provenance": provenance,
    }


def bench_case(
    x: Labeled,
    others: dict[str, list[dict[str, Any]]],
    golds: dict[str, dict[str, Any]],
    today: date,
) -> dict[str, Any]:
    """A TamizBench case. others: results on the other engines that block it;
    golds: their own reference answers."""
    requests = [to_case_request(r) for r in x.requests]
    digest = hashlib.sha256(json.dumps(requests, sort_keys=True).encode()).hexdigest()
    targets: list[dict[str, Any]] = []
    for target, results in {x.target: x.results, **others}.items():
        t: dict[str, Any] = {
            "target": target,
            "blocked": True,
            "rule_ids": sorted({i for r in results for i in rule_ids(r)}),
        }
        if target in golds:
            t["gold"] = golds[target]
        targets.append(t)
    label: dict[str, Any] = {"decision": x.answer["decision"]}
    if x.answer["decision"] == "false_positive":
        label |= {"gold": x.answer, "gold_source": "author"}
    return {
        "schema_version": SCHEMA_VERSIONS["case"],
        "id": "tb-" + digest[:12],
        "tiers": ["lite", "full"] if len(targets) == 3 else ["lite"],
        "app": x.job.template.app,
        "label": label,
        "requests": requests,
        "targets": targets,
        "provenance": {
            "source": "synthetic",
            "created": today.isoformat(),
            "builder": GENERATOR,
            "template": x.template if x.job.kind == "scan" else x.job.template.id,
            "seed": x.job.seed_name,
        },
    }
