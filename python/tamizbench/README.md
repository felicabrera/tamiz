# tamizbench

Tools to build TamizBench cases from audit logs, run models on them and score the answers with the Tamiz harness. The design is in [ADR 0013](../../docs/adr/0013-tamizbench.md).

## Building cases from owned production logs

Private inputs live in a work directory outside the repository, passed with `--work`: the parsed events, the host map, the sanitizer key, the review sheet and every intermediate file. Nothing in it is committed or uploaded; only labeled cases that passed the replay check and the leak check are candidates for publication.

```sh
tamiz parse audit.log > "$WORK/events.jsonl"
make build && make harness-up   # bin/tamiz and the engines
uv run tamizbench build  --work "$WORK" "$WORK/events.jsonl"
uv run tamizbench select --work "$WORK"
# label review.csv (decision: false_positive, attack or skip), then run select again
```

`build` groups events into clusters (host, method, path shape and the set of inbound CRS detections), proposes a label for each, sanitizes one representative request and replays the original and the sanitized request on plain CRS with `tamiz replay`. A cluster becomes a candidate only if the sanitized request reproduces the detections and the block of the original on the primary target, and if no original value or operator word is found in it. It writes `candidates.jsonl`, `clusters.csv` and `rejected.jsonl`.

`select` keeps one candidate per proposal, application and detection set, caps how many share a rule set, writes `review.csv` for the operator and writes the labeled cases to `bench.jsonl`. Decisions already in `review.csv` are kept across runs.

## The work directory

| File | Written by | Content |
| --- | --- | --- |
| `source.json` | operator | `notes`: engine, CRS and audit log settings of the source, copied to each case; `brands`: words that identify the operator |
| `hosts.json` | build, then operator | real host to public `.example` name and application kind |
| `sanitizer.key` | build | the key of the deterministic replacements |
| `review.csv` | select, then operator | the selected candidates with the decision column |

The audit log format depends on the engine version and on `SecAuditLogFormat`, `SecAuditLogParts` and `SecAuditLogType`, so record them in `source.json` for every source.

## Sanitization

Values that identify people, sessions or machines (emails, JWTs, UUIDs, IP addresses, hex strings, opaque tokens, long numbers) are replaced with keyed, deterministic values of the same shape, so a value maps to the same replacement everywhere in a request and characters that rules look at are kept. Hosts go through the host map; hosts of other sites inside URLs become `site-xxxx.example`. Free text and arguments that name personal data are scrambled letter by letter, in the query, in Referer and Origin, and in form and JSON bodies; any other body is scrambled unless a rule matched it. Only headers that describe the client software and the request format are kept, plus any header a rule matched; cookies are kept only when a rule matched them.

The leak check compares every candidate with every original value the sanitizer replaced or dropped, across all clusters, and with the operator words. Path segments that match no identifier pattern (slugs, file names) are kept for realism, which is why the operator reviews the sanitized request of every case in `review.csv` before it is published.

## Verifying cases and attaching reference answers

```sh
uv run tamizbench verify --work "$WORK" "$WORK/events.jsonl"
uv run tamizbench select --work "$WORK"
```

`verify` replays every labeled case on every engine (Coraza, ModSecurity 2 and libmodsecurity 3) at each pinned CRS release and writes `verified.jsonl`. A case is in the `lite` tier when it reproduces on Coraza at the CRS LTS release, and in the `full` tier when it reproduces on all three engines. `select` attaches the reference exclusions in `golds.jsonl` (one `{id, gold, gold_source}` per line) to false positive cases; `gold_source` is `maintainer` when the exclusion is the one running in production and `author` when the case author wrote it. Every gold should pass `tamiz validate` with the regression step on each target of its case.

## Running a model

```sh
uv run tamizbench run --bench bench.jsonl --tier lite \
  --endpoint http://127.0.0.1:8080/v1 --model NAME --api-key-env MY_KEY \
  --revision REV --quantization Q4_K_M --runtime llama.cpp --runtime-version b1234 \
  --out runs/NAME-lite.jsonl
uv run tamizbench score --bench bench.jsonl --run runs/NAME-lite.jsonl
```

`run` replays each case's requests on the scored target (`lite`: Coraza at the CRS LTS release; `full`: every verified target), builds the prompt from the event that engine wrote and asks the model once, with temperature 0 and the exclusion JSON Schema as the response format (`--response-format json_object` or `none` for servers without schema support). A case that no longer produces its recorded rules or block is written as a bench error and the model is not asked. The run file starts with a record of the model, revision, quantization, runtime, hardware, prompt version and harness versions, then has one answer per case and target with the raw output, latency and token usage. The API key is read from the environment variable named by `--api-key-env` and never written to the run file.

`score` checks each answer against the exclusion schema and validates every proposed exclusion with `tamiz validate` on the same target (with the regression step for the `full` tier). It writes `RUN.score.json` with one row per answer and the summary: TamizScore, outcome counts, attack recall, missed attack rate, false positive pass rate, unsafe rate, invalid rate, abstention rate, mean minimality, minimality relative to the gold, and latency and token figures. Bench errors are reported and left out of every rate.

The prompt text is fixed in `prompt.py` and versioned with `PROMPT_VERSION`; scores from different prompt or score versions are not comparable.

## Published versions

| Bench version | Dataset tag | Cases | `bench.jsonl` SHA-256 |
| --- | --- | --- | --- |
| 0.2.0 | [`v0.2.0`](https://huggingface.co/datasets/felicabrera/TamizBench/tree/v0.2.0) | 200 (115 false positive, 85 attack; 169 in `full`; 146 synthetic) | `c430345ca753cc59a044fa9b2a7ec0337fb801448a144c768413682450281743` |
| 0.1.0 | [`v0.1.0`](https://huggingface.co/datasets/felicabrera/TamizBench/tree/v0.1.0) | 54 (27 false positive, 27 attack; 50 in `full`) | `31ec7872543f9f8e5b74db036b77f0c0e16dd6ea5967b59cf55c83627f0c8936` |

## Baseline

A generic model, before any Tamiz training, on bench 0.1.0, `lite` tier, prompt `tamizbench-prompt/0.1.0`, score `tamizbench-score/0.1.0`.

| Model | Runtime | Hardware | TamizScore | Attack recall | FP pass rate | Unsafe | Invalid | Latency p50 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Qwen4 35B-A3B (MLX, 34 GB build, low reasoning effort) | oMLX | Apple M5 Pro, 48 GB | 0.608 | 0.70 | 0.78 | 0.00 | 0.07 | 10.4 s |

The misses are instructive: seven attacks answered as false positives (scanner probes whose request looks benign, a Next.js image proxy SSRF probe, a WordPress login probe), four answers that put `REQUEST_METHOD` in the target collection even though the schema was the response format (the server did not enforce it), and two OAuth cases where the exclusion covered `redirect_uri` but not the second URL argument the same rule matches.
