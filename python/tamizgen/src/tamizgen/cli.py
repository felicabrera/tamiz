"""tamizgen: build the training dataset and the synthetic bench cases."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path
from typing import Any

from tamizbench.build import Replayer
from tamizbench.run import engine_versions
from tamizbench.score import Validator

from tamizgen.apps import split_of
from tamizgen.generate import (
    Job,
    Labeled,
    Labeler,
    Rejected,
    Signature,
    bench_case,
    example,
    jobs,
    signature,
)


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows))


def label_all(
    labeler: Labeler, todo: list[Job], workers: int, dropped: Counter[str]
) -> Iterator[Labeled]:
    """Label the jobs in parallel (Coraza runs in process), in job order."""

    def one(job: Job) -> Labeled | str:
        try:
            return labeler.label(job)
        except Rejected as e:
            return str(e)

    with ThreadPoolExecutor(workers) as pool:
        for i, got in enumerate(pool.map(one, todo), 1):
            if i % 500 == 0:
                print(f"{i}/{len(todo)}", file=sys.stderr, flush=True)
            if isinstance(got, str):
                dropped[got] += 1
            else:
                yield got


def signatures_of(labeler: Labeler, cases: list[dict[str, Any]], workers: int) -> set[Signature]:
    """The findings of the bench cases on the Coraza targets of the dataset."""
    out: set[Signature] = set()

    def one(work: tuple[dict[str, Any], int]) -> Signature | None:
        case, pl = work
        target = f"coraza/crs-{labeler.crs}/pl{pl}"
        events = [r["event"] for r in labeler.replay(target, case["requests"]) if r.get("event")]
        return signature(events) if events else None

    with ThreadPoolExecutor(workers) as pool:
        for s in pool.map(one, [(c, pl) for c in cases for pl in (1, 2, 3, 4)]):
            if s is not None and s[0]:
                out.add(s)
    return out


def cmd_dataset(a: argparse.Namespace, labeler: Labeler) -> int:
    bench = [c for p in a.bench for c in read_jsonl(p)]
    versions = engine_versions(a.harness)
    forbidden = signatures_of(labeler, bench, a.workers)
    dropped: Counter[str] = Counter()
    per_signature: Counter[tuple[Signature, str]] = Counter()
    rows: dict[str, list[dict[str, Any]]] = {"train": [], "val": []}
    ids: set[str] = set()
    todo = jobs(("train", "val"), a.per_template, a.attack_share)
    for x in label_all(labeler, todo, a.workers, dropped):
        sig = signature([r["event"] for r in x.results])
        if sig in forbidden:
            dropped["same finding as a bench case"] += 1
            continue
        if per_signature[sig, x.target] >= a.max_per_signature:
            dropped["enough examples of this finding"] += 1
            continue
        split = split_of(x.job.template.app)
        row = example(x, split, a.date, versions)
        if row["id"] in ids:
            dropped["duplicate"] += 1
            continue
        ids.add(row["id"])
        per_signature[sig, x.target] += 1
        rows[split].append(row)
    for split, got in rows.items():
        write_jsonl(a.out / f"{split}.jsonl", got)
        decisions = Counter(r["answer"]["decision"] for r in got)
        print(f"{split}: {len(got)} examples {dict(decisions)}")
    print(f"jobs: {len(todo)}, dropped: {dict(dropped.most_common())}")
    return 0


def cmd_bench(a: argparse.Namespace, labeler: Labeler) -> int:
    dropped: Counter[str] = Counter()
    chosen: dict[str, list[Labeled]] = {"false_positive": [], "attack": []}
    want = {"attack": round(a.size * a.attack_share)}
    want["false_positive"] = a.size - want["attack"]
    seen = signatures_of(labeler, [c for p in a.bench for c in read_jsonl(p)], a.workers)
    pool = list(label_all(labeler, jobs(("test",), a.per_template, 0.5), a.workers, dropped))
    # Take one case per template and kind at a time, so none dominates.
    groups: dict[str, list[Labeled]] = {}
    scans: Counter[str] = Counter()
    for x in pool:
        if x.job.kind == "scan":
            uri = x.requests[0]["uri"]
            scans[uri] += 1
            if scans[uri] > a.max_per_scan:
                dropped["enough scans of this path"] += 1
                continue
        group = "scan" if x.job.kind == "scan" else f"{x.job.kind}/{x.job.template.id}"
        groups.setdefault(group, []).append(x)
    while any(groups.values()):
        for queue in groups.values():
            while queue:
                x = queue.pop(0)
                sig = signature([r["event"] for r in x.results])
                decision = x.answer["decision"]
                if sig in seen:
                    dropped["same finding as another case"] += 1
                    continue
                if len(chosen[decision]) < want[decision]:
                    seen.add(sig)
                    chosen[decision].append(x)
                break
    rows: list[dict[str, Any]] = []

    def check(x: Labeled, engine: str) -> tuple[list[dict[str, Any]], dict[str, Any] | None] | str:
        """The results on another engine and its own gold when it differs."""
        target = x.target.replace("coraza/", f"{engine}/")
        try:
            if x.answer["decision"] == "attack":
                return labeler.attack_replays(target, x.requests[0], x.requests[0])[0], None
            results = labeler.stable(target, x.requests)
            if not all(r["blocked"] for r in results):
                return "not blocked"
            # The answer for Coraza is often valid here too. It also covers the
            # chained rules for which ModSecurity reports a TX variable.
            if labeler.validator(target, x.requests, x.answer).get("passed"):
                return results, None
            gold, _ = labeler.gold(target, x.requests, results, x.job.template.about)
        except Rejected as e:
            return str(e)
        return results, gold

    # Each engine has its own container, which takes one case at a time.
    with ThreadPoolExecutor(max(1, len(a.engines))) as engines:
        for x in chosen["false_positive"] + chosen["attack"]:
            others: dict[str, list[dict[str, Any]]] = {}
            golds: dict[str, dict[str, Any]] = {}
            work = {e: engines.submit(check, x, e) for e in a.engines}
            for engine, done in work.items():
                got = done.result()
                if isinstance(got, str):
                    dropped[f"{engine}: {got}"] += 1
                    continue
                target = x.target.replace("coraza/", f"{engine}/")
                others[target] = got[0]
                if got[1]:
                    golds[target] = got[1]
            rows.append(bench_case(x, others, golds, a.date))
            if len(rows) % 20 == 0:
                print(f"{len(rows)} cases verified", file=sys.stderr, flush=True)
    write_jsonl(a.out, rows)
    print(f"{len(rows)} cases, full tier: {sum('full' in r['tiers'] for r in rows)}")
    print(f"labels: {dict(Counter(r['label']['decision'] for r in rows))}")
    print(f"apps: {dict(Counter(r['app'] for r in rows))}")
    print(f"dropped: {dict(dropped.most_common())}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="tamizgen", description=__doc__)
    p.add_argument("--tamiz", type=Path, default=Path("bin/tamiz"))
    p.add_argument("--harness", type=Path, default=Path("harness"))
    p.add_argument("--workers", type=int, default=6)
    p.add_argument("--date", type=date.fromisoformat, default=date.today())
    sub = p.add_subparsers(required=True)
    d = sub.add_parser("dataset", help="build train.jsonl and val.jsonl")
    d.add_argument("--per-template", type=int, default=40)
    d.add_argument("--attack-share", type=float, default=0.35)
    d.add_argument("--max-per-signature", type=int, default=3)
    d.add_argument(
        "--bench", type=Path, action="append", default=[], help="bench cases to keep out"
    )
    d.add_argument("--out", type=Path, required=True, help="output directory")
    d.set_defaults(func=cmd_dataset)
    b = sub.add_parser("bench", help="build synthetic TamizBench cases")
    b.add_argument("--size", type=int, default=146)
    b.add_argument("--per-template", type=int, default=16)
    b.add_argument("--attack-share", type=float, default=0.4)
    b.add_argument("--max-per-scan", type=int, default=2, help="cases that ask for the same path")
    b.add_argument("--bench", type=Path, action="append", default=[], help="cases already in it")
    b.add_argument(
        "--engines",
        nargs="*",
        default=["modsec2", "modsec3"],
        help="engines to verify besides Coraza (they need the harness containers)",
    )
    b.add_argument("--out", type=Path, required=True)
    b.set_defaults(func=cmd_bench)
    a = p.parse_args(argv)
    labeler = Labeler(Replayer(a.tamiz, a.harness), Validator(a.tamiz, a.harness, False))
    return int(a.func(a, labeler))
