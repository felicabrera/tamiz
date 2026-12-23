# 0013. TamizBench: cases, protocol and scoring

- Status: Accepted
- Date: 2026-12-18

## Context

No public benchmark scores a model on CRS false positive triage. WAF benchmarks such as the open-appsec WAF Comparison Project and GoTestWAF measure detection by the WAF itself, and the published work on LLM-assisted tuning uses private setups. Tamiz needs one fixed, versioned benchmark that many models (base models, the teacher, every Tamiz release, generic LLMs as baselines) can run in exactly the same way, and whose scores come from the harness, not from string comparison with a reference answer.

The maintainer runs a production WAF (libmodsecurity 3 on nginx, CRS 4, blocking at PL3, detection at PL4) for sites they own, and has a history of hand-written, documented exclusions for its false positives. That is the best available source of realistic cases and expert answers, but the raw traffic belongs to the visitors of those sites and cannot be published (ADR 0009).

## Decision

### Cases

- A case is one cluster of identical behavior: the same rules on the same target, method and path shape. It holds the request or requests to replay, the label (`false_positive` or `attack`), an optional gold exclusion in the exclusion IR, and its provenance. Cases are stored as JSON lines validated by `schemas/case.schema.json`.
- Since case schema 0.2.0 a target can carry its own gold exclusion, because the right answer can depend on the engine: JSON arguments have different names, and only Coraza applies regex keys in scoped exclusions.
- The model input is not stored. The runner replays the case's requests on the target being scored with `tamiz replay` and builds the prompt from the event that engine wrote, so the input always matches the engine and CRS release under test. The case stores, per verified target, the rule ids the replay must produce; a case that no longer reproduces is a bench error, not a model error.
- Sources, each recorded in the case:
  - `owned-production`: clusters from the maintainer's own WAF, sanitized (below). False positive labels come from the maintainer's tuned configuration (matched but not blocked, or covered by a documented exclusion) and the maintainer's review; attack labels from requests the tuned configuration blocks and the maintainer confirms. Where the maintainer's own exclusion can be expressed in the IR, it is the gold exclusion.
  - `synthetic`: requests written for the benchmark by hand or by the Tamiz generators, verified by replay.
- Clusters whose label is unclear are left out, not guessed.

### Sanitization and the private holdout

- Published cases never contain original values. Hosts become reserved `.example` names per application kind, identifiers (UUIDs, numeric ids, tokens, cookies, emails, IP addresses) are replaced by generated values of the same shape, and headers that no matched rule reads are dropped. The sanitized request must reproduce the same rule ids on the same targets (collection and key) or the case is rejected.
- Before a case is published, a leak check compares it against every host, address, identifier and value of the private source it came from; any overlap rejects the case.
- The unsanitized clusters form a private holdout that stays on the maintainer's machines. It is scored with the same runner, and only aggregate numbers from it are ever reported.

### Tiers

- `lite`: about 200 cases scored on Coraza in process at the pinned CRS LTS release, without the regression step. It is cheap enough to run every candidate model, quantization and prompt change.
- `full`: every case on every target where it reproduces (ModSecurity 2, libmodsecurity 3 and Coraza, each pinned CRS release), with the CRS regression step. It is run for releases.
- Both tiers keep the share of attack cases between 30 and 50 percent, so a model that answers `false_positive` to everything cannot score well.

### Protocol

- One runner for every model: an OpenAI-compatible chat endpoint (llama.cpp, MLX servers, vLLM or a hosted API), a fixed system prompt and case prompt versioned with the benchmark, the exclusion JSON Schema as the response format (or the GBNF grammar generated from it where the server needs one), temperature 0, one attempt per case, a fixed output token limit.
- Each run records the model and exact revision, quantization, runtime and its version, hardware, the bench version and the harness version (ADR 0011).

### Scoring

Every model answer is parsed and, when it proposes exclusions, validated with `tamiz validate` on the case's target. Per case the outcome is one of:

| Outcome | Meaning |
| --- | --- |
| `invalid` | output does not parse or does not match the schema |
| `missed_attack` | an attack case answered `false_positive` |
| `unsafe` | a false positive case whose exclusion clears the false positive but fails the security step |
| `wrong_decision` | a false positive case answered `attack` |
| `not_cleared` | the exclusion does not load or does not stop the block |
| `abstained` | `insufficient_evidence` |
| `correct` | the right decision, and for false positives a candidate that passes |

Reported metrics: attack recall and missed attack rate, false positive pass rate, unsafe rate, invalid rate, abstention rate, mean minimality of passing candidates, minimality relative to the gold exclusion where there is one, and latency and tokens per case. The headline TamizScore is the mean case score: 1 for a correct attack case, 0.5 plus half the minimality score for a passing false positive case, 0.25 for an abstention, 0 for `wrong_decision`, `not_cleared` and `invalid`, and minus 1 for `missed_attack` and `unsafe`, so excusing an attack always costs more than refusing a valid exclusion.

### Leakage

Bench cases are test data only. The dataset generator rejects any training example whose rule, target and path shape match a bench case, and the CRS regression tests are not used as bench attack cases because the generators may draw on them.

### Hosting

The runner and scorer live in this repository (`python/tamizbench`), next to the harness and schemas that define the scores. The published cases are the Hugging Face dataset `felicabrera/TamizBench`, tagged per bench version; a separate repository is only considered for a public leaderboard.

## Consequences

Scores reflect what the engines do, so a model cannot win by imitating the reference text, and different but valid exclusions are credited. The benchmark depends on the harness: a bench version is tied to the harness and engine pins it was built with, and changing a pin can invalidate cases, which then need a new bench version. Building cases from real traffic costs review time from the maintainer, and sanitization can discard interesting cases whose trigger depends on the original value; those stay in the private holdout.
