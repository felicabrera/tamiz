"""Decision accuracy of LoRA checkpoints on validation data, with mlx-lm.

The validation loss averages over every token of an answer, but the decision is
one or two of them: a checkpoint can reach a low loss and still call most false
positives attacks. This compares the probabilities of the decisions after the
fixed start of the answer, without generating the rest.

    python mlx_decide.py --model base/M --data data/M/valid.jsonl ADAPTER_DIR...

Runs in the training environment, like mlx_lora.py.
"""

from __future__ import annotations

import argparse
import collections
import json
import random

import mlx.core as mx
from mlx_lm import load

PREFIX = '{"schema_version":"0.1.0","decision":"'
DECISIONS = ["false_positive", "attack", "insufficient_evidence"]


def split_point(options: list[list[int]]) -> int:
    """Index of the first token where the options are not all the same."""
    n = 0
    while len({o[n] for o in options}) == 1:
        n += 1
    return n


def decide(model, tokenizer, messages) -> str:
    text = tokenizer.apply_chat_template(
        messages, add_generation_prompt=True, tokenize=False, enable_thinking=False
    )
    options = [tokenizer.encode(f'{text}{PREFIX}{d}"', add_special_tokens=False) for d in DECISIONS]
    n = split_point(options)
    logits = model(mx.array([options[0][:n]]))[0, -1]
    return max(zip(DECISIONS, options, strict=True), key=lambda x: logits[x[1][n]].item())[0]


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--model", required=True)
    p.add_argument("--data", required=True, help="valid.jsonl written by tamiztrain")
    p.add_argument("--sample", type=int, default=100, help="rows to use, 0 for all")
    p.add_argument("adapters", nargs="+")
    a = p.parse_args()
    with open(a.data) as f:
        rows = [json.loads(line)["messages"] for line in f]
    if 0 < a.sample < len(rows):
        rows = random.Random(0).sample(rows, a.sample)
    for adapter in a.adapters:
        model, tokenizer = load(a.model, adapter_path=adapter)
        seen = collections.Counter()
        for m in rows:
            want = json.loads(m[-1]["content"])["decision"]
            seen[want, decide(model, tokenizer, m[:-1])] += 1
        right = sum(n for (want, got), n in seen.items() if want == got)
        wrong = {f"{w} as {g}": n for (w, g), n in seen.items() if w != g}
        print(f"{adapter}: {right}/{len(rows)} right", wrong or "", flush=True)


if __name__ == "__main__":
    main()
