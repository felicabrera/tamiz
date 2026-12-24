# 0011. Inference runtimes and benchmark pinning

- Status: Accepted
- Date: 2026-12-18

## Context

Local measurements on the development machine (M5 Pro, 48 GB) with a 35B MoE model showed oMLX decoding about 35% faster than mlx-lm on the same weights, with kernels that are not bit-identical. Docker Desktop's VM held 16 GB of memory, which slowed model serving on the same machine.

## Decision

- The CLI talks to any OpenAI-compatible server (llama.cpp `llama-server`, oMLX, mlx-lm). Grammar-constrained decoding uses GBNF on llama.cpp and JSON Schema where the server supports it. The GBNF grammar is generated from `schemas/exclusion.schema.json` with the converter of the pinned llama.cpp release and is never edited by hand, so the JSON Schema stays the only contract. It is generated with the inference client (Phase 3); Phase 1 ships the schema only.
- TamizBench results always record runtime name, version and commit, quantization and sampling settings; results from different runtimes are reported separately.
- On the development machine the harness containers have explicit memory limits, and the Coraza fast path runs natively, so the harness and a model server can coexist in 48 GB.

## Consequences

Users can choose the runtime that fits their hardware. Benchmark tables are longer, but comparable.

## Addendum, 2026-12-24: a schema for decoding

llama.cpp builds its grammar with the required keys of an object first and the optional ones after them, each group in the order of `properties`, and it ignores `if`/`then`. In the exclusion schema `target` is required only for `remove_target`, so the grammar allowed it only at the end of the object, while models are trained to write it after `action`. A trained Granite 4.1 3B left it out of every `remove_target` answer: 126 of 200 answers on TamizBench were invalid.

- `schemas/decoding/exclusion.json` accepts the same documents as `schemas/exclusion.schema.json`, with the conditions written as alternatives in which every key is required. The CLI and TamizBench send it as the response format. Tests check that both schemas agree.
- The prompt still shows `schemas/exclusion.schema.json`, and answers are still validated against it, so prompt and scores do not change version. TamizBench runs record the response schema; older runs without that field used the exclusion schema directly.
- `tamiztrain` writes every training answer in the order of `properties`, which is the order this schema produces. Changing that order changes what a trained model must emit, so it needs a schema version bump and new training data.

This replaces an earlier addendum that explained the missing `target` by the order of the training answers alone.
