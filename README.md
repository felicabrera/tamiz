# Tamiz

Tamiz is an open source small language model and toolkit for WAF tuning. It diagnoses false positives raised by the OWASP Core Rule Set (CRS) and proposes the narrowest exclusion that fixes them, for ModSecurity 2.x, libmodsecurity 3.x and Coraza.

> Status: early development (Phase 1, verification harness). No model has been released yet.

## Why

Generic LLMs asked to fix a WAF false positive tend to invent SecLang syntax, disable whole rules instead of one target, mix up CRS v3 and v4 conventions, ignore engine differences (Coraza uses RE2, so some ModSecurity regexes do not load) and sometimes exclude a real attack. Tamiz takes a different approach:

- **Verifiable**: no exclusion counts as correct until it has passed a harness that loads it into the real engines and replays traffic against them.
- **Hybrid**: everything deterministic is done in code (log parsing, rule lookup, rendering SecLang). The model only decides: false positive or attack, the minimal safe scope, and the justification.
- **Structured**: the model emits JSON validated against a schema and constrained by a grammar; templates render it to SecLang for the target engine and CRS version.
- **Small**: the target is useful inference on CPU only with 8 GB of RAM.
- **Safe by default**: suggestion mode. Nothing is applied to a blocking WAF without explicit human approval.

## Components

| Component | Where | Language |
| --- | --- | --- |
| `tamiz` CLI: parse audit logs, render and validate exclusions, analyze events | this repository, `cmd/tamiz` | Go |
| Verification harness: engine x CRS matrix, validation pipeline, verdicts | `internal/harness`, `harness/` | Go, Docker |
| Dataset generation, training and benchmark runners | `python/` | Python 3.13 (uv) |
| Models (safetensors, GGUF, MLX), dataset, TamizBench | Hugging Face | |

## Quick start

Requirements: Go 1.26 or newer. Docker is needed only for the ModSecurity engines of the harness.

```sh
go install github.com/felicabrera/tamiz/cmd/tamiz@latest
tamiz version
```

From a checkout:

```sh
make build      # builds bin/tamiz
make test       # Go and Python unit tests
```

## Supported targets

| Engine | Version | CRS |
| --- | --- | --- |
| ModSecurity 2 + Apache httpd | 2.9.16 | 3.3.10, 4.25.2 (LTS), 4.31.0 |
| libmodsecurity 3 + nginx | 3.0.18 | 3.3.10, 4.25.2 (LTS), 4.31.0 |
| Coraza | 3.8.2 | 4.25.2 (LTS), 4.31.0 (3.3.10 is tested; see the compatibility notes) |

Exact pins live in `harness/versions.env` and are recorded in every verdict.

## Documentation

- [Architecture decisions](docs/adr/)
- [State of the art research](docs/research/2026-12-state-of-the-art.md)
- [Versioning policy](VERSIONING.md) and [compatibility matrix](docs/COMPATIBILITY.md)
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md)

## License

Apache License 2.0. See [LICENSE](LICENSE). OWASP CRS, ModSecurity and Coraza are also Apache 2.0 projects; Tamiz is not affiliated with or endorsed by OWASP.
