# tamiztrain

Turns the Tamiz dataset into fine-tuning data and holds the training configurations of the Tamiz models.

## Data

```sh
uv run tamiztrain --dataset DATASET_DIR --tokenizer base/Qwen3.5-2B/tokenizer.json --out data/Qwen3.5-2B
```

It reads `train.jsonl` and `val.jsonl` of the dataset and writes `train.jsonl` and `valid.jsonl` in the chat format of mlx-lm, with the same prompt TamizBench uses (`tamizbench-prompt`). Rows longer than `--max-tokens` (4096) are dropped instead of truncated, because a cut answer teaches nothing, and attacks above `--attack-share` (0.4) are left out.

## Training on a Mac

Training runs in its own environment with `mlx-lm`; it is not a dependency of the workspace. The configurations in `configs/` use paths relative to the working directory: `base/` holds the base models, `data/` the output of `tamiztrain` and `adapters/` the result.

```sh
mlx_lm.lora -c configs/granite-4.1-3b.yaml         # Granite
python src/tamiztrain/mlx_lora.py -c configs/tamiz1-2b.yaml   # Qwen3.5
```

Qwen3.5 needs `mlx_lora.py`. Most of its layers use a linear attention that mlx-lm trains token by token, keeping the state of every token in memory, so prompts of a few thousand tokens do not fit in 48 GB. The wrapper solves the same recurrence in chunks of 64 tokens with matrix products. Values and gradients match the original loop to about 1e-6 on the CPU (`tests/test_mlx_lora.py`, which needs `mlx-lm` and `pytest` in the training environment and is skipped elsewhere).
