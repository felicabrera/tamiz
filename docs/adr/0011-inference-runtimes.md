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

## Addendum, 2026-12-23: key order

llama.cpp builds its grammar with the keys of an object in the order of `properties` in the schema. A model trained on another order cannot write the key it expects next, and skips it when it is optional: an early checkpoint left `target` out of 28 of 32 answers for this reason, although most of its decisions were right. `tamiztrain` therefore writes every training answer in the order of the schema. Changing the order of `properties` in `schemas/exclusion.schema.json` changes what a trained model must emit, so it needs a schema version bump and new training data.
