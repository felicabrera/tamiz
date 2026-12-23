"""Chat data for fine-tuning, from the examples tamizgen wrote.

Every line is {"messages": [system, user, assistant]}, the format that mlx-lm,
PEFT and Unsloth read. The system and user messages are built by the same code
as the TamizBench prompt, so a model is trained on the input it is tested on.

Examples longer than the token limit are left out: the trainers cut long
sequences at the end, which is where the answer is.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Callable, Iterable
from pathlib import Path
from random import Random
from typing import Any, cast

from tamizbench.prompt import PROMPT_VERSION, case_prompt, system_prompt
from tokenizers import Tokenizer

# Room for the chat template around the three messages.
TEMPLATE_TOKENS = 32


def in_schema_order(value: Any, node: dict[str, Any], schema: dict[str, Any]) -> Any:
    """The same value with object keys in the order the schema lists them.

    Servers that constrain the output with a grammar built from the schema
    (llama.cpp) only accept that order. A model trained on another one is cut
    off from the key it wants to write next and leaves optional keys out.
    """
    if "$ref" in node:
        name = str(node["$ref"]).removeprefix("#/$defs/")
        node = cast(dict[str, Any], schema["$defs"][name])
    if isinstance(value, list):
        items = cast(dict[str, Any], node.get("items", {}))
        return [in_schema_order(v, items, schema) for v in cast(list[Any], value)]
    if isinstance(value, dict):
        obj = cast(dict[str, Any], value)
        props = cast(dict[str, dict[str, Any]], node.get("properties", {}))
        if unknown := set(obj) - set(props):
            raise ValueError(f"keys not in the schema: {sorted(unknown)}")
        return {k: in_schema_order(obj[k], p, schema) for k, p in props.items() if k in obj}
    return value


def messages(example: dict[str, Any], system: str, schema: dict[str, Any]) -> list[dict[str, str]]:
    user = case_prompt(
        example["events"], example["target"], example["provenance"]["engine_version"]
    )
    ordered = in_schema_order(example["answer"], schema, schema)
    answer = json.dumps(ordered, ensure_ascii=False, separators=(",", ":"))
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
        {"role": "assistant", "content": answer},
    ]


def convert(
    examples: Iterable[dict[str, Any]],
    system: str,
    schema: dict[str, Any],
    count: Callable[[str], int],
    max_tokens: int,
    attack_share: float,
    rng: Random,
) -> tuple[list[dict[str, Any]], Counter[str]]:
    """Chat rows in random order. Attacks above attack_share are left out."""
    stats: Counter[str] = Counter()
    kept: dict[str, list[dict[str, Any]]] = {}
    for e in examples:
        row = messages(e, system, schema)
        if sum(count(m["content"]) for m in row) + TEMPLATE_TOKENS > max_tokens:
            stats["too long"] += 1
            continue
        kept.setdefault(e["answer"]["decision"], []).append({"messages": row})
    attacks = kept.get("attack", [])
    rng.shuffle(attacks)
    others = sum(len(v) for k, v in kept.items() if k != "attack")
    limit = round(others * attack_share / (1 - attack_share))
    if others and len(attacks) > limit:
        stats["attack above the share"] = len(attacks) - limit
        kept["attack"] = attacks[:limit]
    for k, v in kept.items():
        stats[k] = len(v)
    rows = [r for v in kept.values() for r in v]
    rng.shuffle(rows)
    return rows, stats


def main() -> int:
    p = argparse.ArgumentParser(prog="tamiztrain", description=(__doc__ or "").split("\n")[0])
    p.add_argument("--dataset", type=Path, required=True, help="directory with train and val.jsonl")
    p.add_argument("--tokenizer", type=Path, required=True, help="tokenizer.json of the base model")
    p.add_argument("--schemas", type=Path, default=Path("schemas"))
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--max-tokens", type=int, default=4096)
    p.add_argument("--attack-share", type=float, default=0.4)
    p.add_argument("--seed", type=int, default=0)
    a = p.parse_args()
    if not 0 <= a.attack_share < 1:
        p.error("--attack-share must be at least 0 and below 1")

    schema = cast(dict[str, Any], json.loads((a.schemas / "exclusion.schema.json").read_text()))
    tokenizer = Tokenizer.from_file(str(a.tokenizer))

    def count(text: str) -> int:
        return len(tokenizer.encode(text, add_special_tokens=False).ids)

    a.out.mkdir(parents=True, exist_ok=True)
    print(f"prompt: {PROMPT_VERSION}", file=sys.stderr)
    # mlx-lm reads the validation split from valid.jsonl.
    for split, name in (("train", "train.jsonl"), ("val", "valid.jsonl")):
        with (a.dataset / f"{split}.jsonl").open() as f:
            rows, stats = convert(
                (json.loads(line) for line in f),
                system_prompt(schema),
                schema,
                count,
                a.max_tokens,
                a.attack_share,
                Random(f"{a.seed}:{split}"),
            )
        with (a.out / name).open("w") as f:
            f.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
        print(f"{split}: {len(rows)} rows {dict(stats)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
