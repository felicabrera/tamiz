# 0008. Distribution and Hugging Face layout

- Status: Accepted
- Date: 2026-12-18

## Context

Code, models and data have different hosting needs. The name `tamiz` is already taken on Hugging Face by an unrelated user; `tamiz-waf` and `tamiz-ai` were free on 2026-12-18.

## Decision

- GitHub (`felicabrera/tamiz`) hosts code and documentation only. Weights and datasets are never committed.
- The `tamiz` CLI is distributed as static binaries through GitHub Releases (GoReleaser), `go install`, a container image on GHCR, and later a Homebrew tap.
- Hugging Face, under the maintainer's personal account (`felicabrera`, decided by the maintainer), hosts one repository per format and size: `Tamiz1-2B` (safetensors), `Tamiz1-2B-GGUF` (Q4_K_M, Q8_0), `Tamiz1-2B-MLX` (4-bit); the dataset `tamiz-dataset`; the benchmark `TamizBench`; and optionally a demo Space `tamiz-demo`.
- The CLI never bundles weights. A later `tamiz model pull` downloads a pinned revision and verifies its hash.

## Consequences

Repository ids are `felicabrera/Tamiz1-2B`, `felicabrera/tamiz-dataset`, `felicabrera/TamizBench` and so on. Repositories can be transferred to an organization later; the ids pinned in the CLI and model cards would then be updated. Users can run the deterministic tools without any model. Model repositories follow conventions users already know from other GGUF and MLX releases.
