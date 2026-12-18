# 0003. Go for the shipped core, Python for the ML pipeline

- Status: Accepted
- Date: 2026-12-18

## Context

Tamiz has two very different halves. The shipped part (CLI, audit log parsing, SecLang rendering, validation, a future sidecar next to the WAF) must be fast, easy to install and safe to run on production hosts. The research part (dataset generation, fine-tuning with mlx-lm and PEFT, benchmarks) lives in the Python ML ecosystem.

Options considered for the shipped part:

- Python: one language for everything, but a heavy runtime on a WAF host and slow streaming parsers.
- Rust: best raw performance, but no SecLang engine exists in Rust, so validation would need FFI to libmodsecurity or Docker.
- Go: Coraza, the reference Go SecLang engine, and go-ftw, the CRS test runner, are Go projects. A single static binary cross-compiles to every target.

Inference speed is dominated by the model runtime (llama.cpp, MLX), not by the CLI language.

## Decision

- Go (module `github.com/felicabrera/tamiz`) for the `tamiz` CLI, parsers, exclusion IR, renderer, harness and sidecar. Coraza is embedded in the binary for in-process validation.
- Python 3.13 with uv (workspace under `python/`) for dataset generation, training and benchmark runners. Python calls the Go binary through JSON lines and never reimplements parsing or rendering.
- The JSON Schemas in `schemas/` are the contract between both sides.

## Consequences

The deterministic logic exists once. `tamiz validate --engine coraza` needs neither Docker nor Python. The project needs both toolchains in CI. Python-side tests validate documents against the shared schemas so drift is caught early.
