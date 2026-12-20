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
