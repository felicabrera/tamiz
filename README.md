# Tamiz

Tamiz is an open source small language model and toolkit for WAF tuning. It diagnoses false positives raised by the OWASP Core Rule Set (CRS) and proposes the narrowest exclusion that fixes them, for ModSecurity 2.x, libmodsecurity 3.x and Coraza.

> Status: early development. The command line tools and the benchmark work; no model has been released yet.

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
| Verification harness: engine x CRS matrix, validation pipeline, verdicts | `internal/engine`, `internal/validate`, `internal/regression`, `harness/` | Go, Docker |
| Dataset generation, training and benchmark runners | `python/` | Python 3.13 (uv) |
| Models (safetensors, GGUF, MLX), dataset | Hugging Face | |
| TamizBench cases | Hugging Face, [`felicabrera/TamizBench`](https://huggingface.co/datasets/felicabrera/TamizBench) | |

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

## Usage

The examples use the files in `internal/cli/testdata` and the audit log fixtures in `internal/auditlog/testdata`, which were produced by the harness.

Parse audit logs (ModSecurity 2 JSON or native, libmodsecurity 3 JSON, Coraza JSON) into events:

```sh
tamiz parse --format text internal/auditlog/testdata/coraza-json.log
```

Render an exclusion document (`schemas/exclusion.schema.json`) to SecLang for one engine. Lints go to stderr; lint errors stop rendering:

```sh
tamiz render --engine modsec2 internal/cli/testdata/comment-narrow.json
```

Validate an exclusion against a real engine. The false positive requests come from audit log entries; the verdict (`schemas/verdict.schema.json`) goes to stdout, and the exit code is 0 when the candidate passes, 2 when it does not and 1 on errors:

```sh
tamiz validate --target coraza/crs-4.25.2/pl1 \
  --exclusion internal/cli/testdata/comment-narrow.json \
  --event d1889a52bea5b1878ad425e4 internal/auditlog/testdata/coraza-json.log
```

Replay requests against plain CRS, with no exclusion loaded, to see which rules a target fires. The input is the JSON lines printed by `tamiz parse`; each output line has the status, whether CRS blocked the request, the rule ids and the audit event:

```sh
tamiz parse internal/auditlog/testdata/coraza-json.log | tamiz replay --target modsec3/crs-4.31.0/pl2
```

Coraza runs in process. The ModSecurity targets (`modsec2/...`, `modsec3/...`) need the harness containers:

```sh
make harness-up
make test-integration   # integration tests, one package at a time
```

Ask a model about the blocked requests of a log. The model runs behind an OpenAI-compatible server on this machine (llama.cpp `llama-server`, mlx-lm, oMLX); log contents are not sent anywhere else unless `--allow-remote` is given:

```sh
tamiz analyze --endpoint http://127.0.0.1:8080/v1 /var/log/modsec_audit.log
tamiz analyze --follow --json /var/log/modsec_audit.log   # watch the log, JSON lines
```

`tamiz model pull` downloads a released model, pinned to a commit and a SHA-256, and prints the path to give to `llama-server` (see `tamiz model list`; the list is empty until the first model is released).

Similar requests are grouped, so the model is asked once per group. Each answer is checked against the event before it is shown (see [ADR 0015](docs/adr/0015-analyze-command.md)), and `--validate` also runs it through the harness.

Rendered exclusions are suggestions. Tamiz never writes to a WAF configuration; review the output before adding it to a WAF in blocking mode.

## Supported targets

| Engine | Version | CRS |
| --- | --- | --- |
| ModSecurity 2 + Apache httpd | 2.9.16 | 3.3.10, 4.25.2 (LTS), 4.31.0 |
| libmodsecurity 3 + nginx | 3.0.18 | 3.3.10, 4.25.2 (LTS), 4.31.0 |
| Coraza | 3.8.2 | 4.25.2 (LTS), 4.31.0 (Coraza does not load CRS 3.3) |

Exact pins live in `harness/versions.env` and are recorded in every verdict.

## Documentation

- [Architecture decisions](docs/adr/)
- [State of the art research](docs/research/2026-12-state-of-the-art.md)
- [Versioning policy](VERSIONING.md) and [compatibility matrix](docs/COMPATIBILITY.md)
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md)

## License

Apache License 2.0. See [LICENSE](LICENSE). OWASP CRS, ModSecurity and Coraza are also Apache 2.0 projects; Tamiz is not affiliated with or endorsed by OWASP.
