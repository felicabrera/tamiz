"""tamizbench command line."""

from __future__ import annotations

import argparse
import csv
import json
import os
import secrets
import sys
from collections import Counter
from pathlib import Path
from typing import Any, cast

from tamizbench import run, score, selection
from tamizbench.build import Replayer, build, case_id
from tamizbench.cluster import cluster, read_events
from tamizbench.sanitize import Sanitizer

# Default application kinds by first host label, used to seed hosts.json.
APP_HINTS = {
    "photos": "photo-library",
    "movies": "media-server",
    "fitness": "health-tracker",
    "auth": "identity-provider",
    "requests": "media-requests",
    "timeline": "location-history",
    "sure": "personal-finance",
    "agents": "agent-platform",
    "app": "web-app",
    "api": "api",
    "cdn": "cdn",
    "forms": "forms",
    "ntfy": "notifications",
    "mailing-cdn": "cdn",
}


def load_hosts(work: Path, hosts_seen: set[str]) -> dict[str, dict[str, str]]:
    """Read work/hosts.json, adding unseen hosts with a default mapping.

    A public name keeps the first host label only when it is a generic
    application word (APP_HINTS); any other label may name a project and
    becomes appN.
    """
    path = work / "hosts.json"
    hosts: dict[str, dict[str, str]] = json.loads(path.read_text()) if path.exists() else {}
    sites: dict[str, int] = {}
    apps: dict[str, int] = {}
    for h in sorted(hosts_seen - set(hosts)):
        if not h or h.replace(".", "").isdigit():
            continue
        labels = h.split(".")
        if len(labels) > 2:
            parent = ".".join(labels[1:])
            first = labels[0]
            if first in APP_HINTS:
                app, label = APP_HINTS[first], first
            else:
                app, label = "web-app", f"app{apps.setdefault(h, len(apps) + 1)}"
        else:
            parent, app, label = h, "website", "www"
        hosts[h] = {
            "public": f"{label}.site{sites.setdefault(parent, len(sites) + 1)}.example",
            "app": app,
        }
    path.write_text(json.dumps(hosts, indent=2, sort_keys=True) + "\n")
    return hosts


def brand_words(hosts: dict[str, dict[str, str]], extra: list[str]) -> frozenset[str]:
    """Host labels that are not generic words, plus the operator's own list
    (personal names, product names) from work/source.json."""
    words = {
        lbl
        for h in hosts
        for lbl in h.split(".")[:-1]
        if len(lbl) >= 4 and not lbl.isdigit() and lbl not in APP_HINTS and lbl != "www"
    }
    return frozenset(words | {w.lower() for w in extra if w})


def load_key(work: Path) -> bytes:
    path = work / "sanitizer.key"
    if not path.exists():
        path.write_text(secrets.token_hex(32))
        path.chmod(0o600)
    return bytes.fromhex(path.read_text().strip())


def prepare(a: argparse.Namespace) -> tuple[list[Any], Sanitizer, dict[str, str], int]:
    """Cluster the events and set up the sanitizer from the work directory.

    Returns (clusters, sanitizer, apps by host, number of events).
    """
    work: Path = a.work
    events = list(read_events(a.events))
    clusters = cluster(events)
    hosts = load_hosts(work, {c.host for c in clusters})
    brands = brand_words(hosts, source(work).get("brands", []))
    sanitizer = Sanitizer(
        key=load_key(work), hosts={h: v["public"] for h, v in hosts.items()}, brands=brands
    )
    return clusters, sanitizer, {h: v["app"] for h, v in hosts.items()}, len(events)


def cmd_build(a: argparse.Namespace) -> int:
    work: Path = a.work
    clusters, sanitizer, apps, n_events = prepare(a)
    cases, rejected, review = build(
        clusters,
        sanitizer,
        Replayer(tamiz=a.tamiz, harness=a.harness),
        apps=apps,
        engines=tuple(a.engines.split(",")),
        min_events=a.min_events,
        notes=str(source(work).get("notes", "")),
    )
    write_jsonl(work / "candidates.jsonl", cases)
    write_jsonl(work / "rejected.jsonl", rejected)
    write_csv(work / "clusters.csv", review)
    proposals = Counter(r["proposal"] for r in review)
    verified = Counter(r["proposal"] for r in review if r["id"] in {c["id"] for c in cases})
    reasons = Counter(r["reason"] for r in rejected)
    print(f"events={n_events} clusters={len(clusters)} proposals={dict(proposals)}")
    print(f"candidates={len(cases)} {dict(verified)} rejected={len(rejected)} {dict(reasons)}")
    return 0


def cmd_verify(a: argparse.Namespace) -> int:
    """Replay the labeled cases on more engines and write work/verified.jsonl.

    select uses the verified version of a case when there is one, so its
    targets and tiers cover every engine it reproduces on.
    """
    work: Path = a.work
    labeled = {
        r["id"]
        for r in selection.read_csv(work / "review.csv")
        if r.get("decision", "").strip() in ("false_positive", "attack")
    }
    clusters, sanitizer, apps, _ = prepare(a)
    chosen = [c for c in clusters if case_id(sanitizer.key, c.key) in labeled]
    cases, rejected, _ = build(
        chosen,
        sanitizer,
        Replayer(tamiz=a.tamiz, harness=a.harness),
        apps=apps,
        engines=tuple(a.engines.split(",")),
        notes=str(source(work).get("notes", "")),
    )
    write_jsonl(work / "verified.jsonl", cases)
    tiers = Counter(" ".join(c["tiers"]) for c in cases)
    print(f"labeled={len(labeled)} verified={len(cases)} {dict(tiers)} rejected={len(rejected)}")
    return 0


def source(work: Path) -> dict[str, Any]:
    """work/source.json describes the source.

    notes: the engine, CRS and audit log settings. The audit log format
    depends on the engine version and on SecAuditLogFormat, SecAuditLogParts
    and SecAuditLogType, so every case records them.
    brands: words that identify the operator and must never be published.
    """
    path = work / "source.json"
    return cast(dict[str, Any], json.loads(path.read_text())) if path.exists() else {}


def cmd_select(a: argparse.Namespace) -> int:
    work: Path = a.work
    candidates = [json.loads(line) for line in (work / "candidates.jsonl").open()]
    verified_path = work / "verified.jsonl"
    if verified_path.exists():
        verified = {c["id"]: c for c in map(json.loads, verified_path.open())}
        candidates = [verified.get(c["id"], c) for c in candidates]
    clusters = {r["id"]: r for r in selection.read_csv(work / "clusters.csv")}
    previous = {
        r["id"]: r["decision"].strip()
        for r in selection.read_csv(work / "review.csv")
        if r.get("decision", "").strip() in selection.DECISIONS
    }
    per_rules = {
        "false_positive": a.fp_per_rules,
        "attack": a.attack_per_rules,
        "review": a.review_per_rules,
    }
    chosen = selection.select(candidates, clusters, per_rules)
    chosen_ids = {c["id"] for c in chosen}
    # Cases the operator already labeled stay selected even if the caps change.
    chosen += [c for c in candidates if c["id"] in previous and c["id"] not in chosen_ids]
    write_csv(work / "review.csv", selection.review_rows(chosen, clusters, previous))
    golds_path = work / "golds.jsonl"
    golds = {g["id"]: g for g in map(json.loads, golds_path.open())} if golds_path.exists() else {}
    bench = selection.balance(selection.labeled(chosen, previous, golds), a.max_attack_share)
    write_jsonl(work / "bench.jsonl", bench)
    proposals = Counter(clusters[c["id"]]["proposal"] for c in chosen)
    labels = Counter(c["label"]["decision"] for c in bench)
    print(f"selected={len(chosen)} {dict(proposals)} labeled={len(bench)} {dict(labels)}")
    return 0


def cmd_run(a: argparse.Namespace) -> int:
    cases = [json.loads(line) for line in a.bench.open() if line.strip()]
    cases = [c for c in cases if a.tier in c["tiers"]]
    if a.limit:
        cases = cases[: a.limit]
    endpoint = run.Endpoint(
        url=a.endpoint,
        model=a.model,
        api_key=os.environ.get(a.api_key_env, "") if a.api_key_env else "",
        response_format=a.response_format,
        max_tokens=a.max_tokens,
        extra_body=json.loads(a.extra_body) if a.extra_body else {},
    )
    schema = json.loads((a.schemas / "exclusion.schema.json").read_text())
    runner = run.Runner(
        endpoint=endpoint,
        replayer=Replayer(tamiz=a.tamiz, harness=a.harness),
        exclusion_schema=schema,
        decoding_schema=json.loads((a.schemas / "decoding" / "exclusion.json").read_text()),
        engine_versions=run.engine_versions(a.harness),
    )
    meta = {
        "revision": a.revision,
        "quantization": a.quantization,
        "runtime": a.runtime,
        "runtime_version": a.runtime_version,
    }
    header = run.run_header(endpoint, a.tier, a.bench_version, a.tamiz, a.harness, meta)
    n = Counter[str]()
    with a.out.open("w") as f:
        f.write(json.dumps(header) + "\n")
        for rec in runner.run(cases, a.tier):
            f.write(json.dumps(rec) + "\n")
            f.flush()
            n[
                "bench_error"
                if rec.get("bench_error")
                else "error"
                if rec.get("error")
                else "answer"
            ] += 1
            print(
                rec["id"],
                rec["target"],
                rec.get("latency_ms", ""),
                rec.get("bench_error") or rec.get("error") or "",
                flush=True,
            )
    print(f"cases={len(cases)} {dict(n)} -> {a.out}")
    return 0


def cmd_score(a: argparse.Namespace) -> int:
    cases: dict[str, dict[str, Any]] = {
        c["id"]: c for c in (json.loads(line) for line in a.bench.open() if line.strip())
    }
    records: list[dict[str, Any]] = [json.loads(line) for line in a.run.open() if line.strip()]
    header = next((r for r in records if r["kind"] == "run"), dict[str, Any]())
    answers = [r for r in records if r["kind"] == "answer"]
    regression = header.get("tier") == "full" if a.regression is None else a.regression
    validate = score.Validator(tamiz=a.tamiz, harness=a.harness, regression=regression)
    schema = score.exclusion_validator(a.schemas)
    rows = [score.score_answer(x, cases[x["id"]], schema, validate) for x in answers]
    summary = {"run": header, "regression": regression, **score.summarize(rows)}
    out = a.out or a.run.with_suffix(".score.json")
    out.write_text(json.dumps({"summary": summary, "cases": rows}, indent=2) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "run"}, indent=2))
    return 0


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w") as f:
        for r in rows:
            f.write(json.dumps(r, sort_keys=True) + "\n")


def write_csv(path: Path, rows: list[dict[str, Any]] | list[dict[str, str]]) -> None:
    if not rows:
        return
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="tamizbench")
    sub = p.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build", help="build cases from clustered audit events")
    b.add_argument(
        "--work", type=Path, required=True, help="private work directory (outside the repository)"
    )
    b.add_argument("--tamiz", type=Path, default=Path("bin/tamiz"))
    b.add_argument("--harness", type=Path, default=Path("harness"))
    b.add_argument("--engines", default="coraza", help="comma-separated engines to verify on")
    b.add_argument("--min-events", type=int, default=1, help="skip clusters with fewer events")
    b.add_argument("events", type=Path, nargs="+", help="events as printed by tamiz parse")
    b.set_defaults(func=cmd_build)
    v = sub.add_parser("verify", help="replay the labeled cases on more engines")
    v.add_argument("--work", type=Path, required=True)
    v.add_argument("--tamiz", type=Path, default=Path("bin/tamiz"))
    v.add_argument("--harness", type=Path, default=Path("harness"))
    v.add_argument("--engines", default="coraza,modsec2,modsec3")
    v.add_argument("events", type=Path, nargs="+", help="events as printed by tamiz parse")
    v.set_defaults(func=cmd_verify)
    s = sub.add_parser("select", help="pick diverse candidates for review and write bench.jsonl")
    s.add_argument("--work", type=Path, required=True)
    s.add_argument("--fp-per-rules", type=int, default=4, help="false positive cases per rule set")
    s.add_argument("--attack-per-rules", type=int, default=2, help="attack cases per rule set")
    s.add_argument("--review-per-rules", type=int, default=2, help="unsure cases per rule set")
    s.add_argument(
        "--max-attack-share",
        type=float,
        default=0.5,
        help="largest share of attacks in bench.jsonl",
    )
    s.set_defaults(func=cmd_select)
    r = sub.add_parser("run", help="run a model on the benchmark")
    r.add_argument("--bench", type=Path, required=True, help="bench.jsonl")
    r.add_argument("--tier", choices=("lite", "full"), default="lite")
    r.add_argument(
        "--endpoint",
        required=True,
        help="OpenAI-compatible base URL, e.g. http://127.0.0.1:8080/v1",
    )
    r.add_argument("--model", required=True, help="model name sent to the endpoint and recorded")
    r.add_argument("--api-key-env", default="", help="environment variable holding the API key")
    r.add_argument(
        "--response-format", choices=("json_schema", "json_object", "none"), default="json_schema"
    )
    r.add_argument("--max-tokens", type=int, default=4096)
    r.add_argument("--extra-body", default="", help="JSON merged into each request body")
    r.add_argument("--revision", default="", help="exact model revision (commit or file hash)")
    r.add_argument("--quantization", default="")
    r.add_argument("--runtime", default="", help="serving runtime, e.g. llama.cpp or mlx-lm")
    r.add_argument("--runtime-version", default="")
    r.add_argument("--bench-version", default="0.2.0")
    r.add_argument("--limit", type=int, default=0, help="run only the first N cases")
    r.add_argument("--tamiz", type=Path, default=Path("bin/tamiz"))
    r.add_argument("--harness", type=Path, default=Path("harness"))
    r.add_argument("--schemas", type=Path, default=Path("schemas"))
    r.add_argument("--out", type=Path, required=True, help="run file (JSON lines)")
    r.set_defaults(func=cmd_run)
    sc = sub.add_parser("score", help="score a run with the harness")
    sc.add_argument("--bench", type=Path, required=True)
    sc.add_argument("--run", type=Path, required=True)
    sc.add_argument("--out", type=Path, default=None, help="default: RUN.score.json")
    sc.add_argument(
        "--regression",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="run the CRS regression step (default: only for the full tier)",
    )
    sc.add_argument("--tamiz", type=Path, default=Path("bin/tamiz"))
    sc.add_argument("--harness", type=Path, default=Path("harness"))
    sc.add_argument("--schemas", type=Path, default=Path("schemas"))
    sc.set_defaults(func=cmd_score)
    a = p.parse_args(argv)
    return int(a.func(a))


if __name__ == "__main__":
    sys.exit(main())
