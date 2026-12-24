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

## Choosing a checkpoint

The validation loss is not enough to choose a checkpoint. It averages over every token of the answer and the decision is only one or two of them: a Granite 4.1 3B checkpoint at iteration 200 had a validation loss of 0.067 and called 22 of 31 legitimate requests attacks, while the one at iteration 1,000, with a loss of 0.065, got all of them right. `mlx_decide.py` measures the decisions on validation data. The benchmark is never used to choose a checkpoint.

```sh
python src/tamiztrain/mlx_decide.py --model base/granite-4.1-3b --data data/granite-4.1-3b/valid.jsonl \
  CHECKPOINT_DIR...
```

A checkpoint directory holds `adapter_config.json` and the weights as `adapters.safetensors`.
