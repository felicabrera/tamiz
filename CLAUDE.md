# CLAUDE.md

Guidance for coding agents working in this repository.

## What this is

Tamiz diagnoses OWASP CRS false positives and proposes minimal exclusions for ModSecurity 2.x, libmodsecurity 3.x and Coraza. The deterministic parts (log parsing, rule lookup, SecLang rendering, validation) are Go; the ML parts (dataset, training, benchmarks) are Python. See `docs/adr/` before changing anything structural.

## Layout

- `cmd/tamiz/`: CLI entry point.
- `internal/`: Go packages (CLI, audit log parsers, exclusion IR, renderer, harness).
- `schemas/`: JSON Schemas and shared examples. They are the contract between Go and Python; change them only with a version bump (see `VERSIONING.md`). The GBNF grammar for llama.cpp is generated from them, never written by hand (ADR 0011).
- `harness/`: engine Dockerfiles, compose file, CRS and engine pins (`harness/versions.env`).
- `python/`: uv workspace (Python 3.13).
- `docs/adr/`: architecture decision records. Add one for every major decision.

## Commands

```sh
make build            # bin/tamiz
make test             # go test ./... and uv run pytest
make lint             # gofmt, go vet, ruff, pyright
make harness-up       # build and start the engine containers
make test-integration # tests that need the engines (build tag "integration")
```

## Rules

- All code, docs, comments and commits are in English.
- Commit subjects follow Conventional Commits (`feat:`, `fix:`, `chore:`, `docs:`, `test:`, `ci:`, `build:`, `refactor:`, `perf:`, `revert:`), imperative mood, no trailing period. Commits are atomic.
- Never add AI attribution, co-author trailers or generated-by notes to code, docs, commits or metadata.
- Do not use the em dash or en dash characters. Use colons, commas or parentheses.
- Markdown prose is soft-wrapped: one line per paragraph or list item.
- Any claim about SecLang, CRS or engine behavior that was not verified against source code, official documentation or the harness must be marked `UNVERIFIED` in the text or code comment where it appears.
- No client logs and no third-party data in the repository. Test fixtures are produced by the harness or written by hand.
- Exclusions are never applied automatically in blocking mode; suggestion mode is the default everywhere.
- Prefer the narrowest exclusion: one target of one rule, scoped by method and path. Whole-rule removal and global scope are last resorts and are penalized by the minimality score.
