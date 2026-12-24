# 0015. The analyze command and its trust boundaries

- Status: Accepted
- Date: 2026-12-23

## Context

`tamiz analyze` connects the audit log parsers, a model and the renderer. The text it gives the model was written by whoever sent the request, which includes attackers, and audit logs hold cookies, tokens and personal data.

## Decision

- Events are grouped by host, method, path shape and detections (rule and target), and the model is asked once per cluster. By default only requests over the inbound anomaly threshold count, which also covers DetectionOnly mode.
- The model input is the TamizBench prompt. Go and Python each build it, and one shared file (`internal/analyze/testdata/prompt.txt`) is checked against both, so a model runs on the text it was trained and measured on. Prompt 0.2.0 cuts long URIs, header values and bodies, quotes the targets, and fences the request with more backticks than it contains.
- The answer is not trusted. It must follow the exclusion schema, name only rules that matched on the target it excludes, have a path scope that is literal except where the path has identifiers, and match the path, method and host of the event. A whole rule is accepted only when the rule reported no target that can be excluded. Chained rules may report only an internal variable; those are listed as unverified. An answer that fails is reported as rejected, without its SecLang. `--validate` also requires the harness to pass it.
- The rule lists of the answer are corrected with the log before those checks. The model chooses which targets to exclude and in what scope; which rules matched on a target is a fact the log records, and most failed exclusions of the first trained model were rules written on the wrong field. The correction needs at least one right rule per target and never adds a target: targets that matched and are not excluded are listed for the reviewer. TamizBench scores the raw answer, without this step.
- Endpoints that are not on the loopback interface are refused unless `--allow-remote` is given, and redirects are not followed.
- Results are printed and nothing is applied. Control characters from logs and answers are removed from the text output.
- `--follow` reads one growing log, survives rotation and truncation, and never waits for the model: the queue of new clusters is bounded, and events that find it full are counted and dropped until the cluster appears again.

## Consequences

A prompt injection in a request can still make the model call an attack a false positive. The checks limit the damage to a scoped suggestion for rules that did match, which a person reviews. The configured paranoia level is not in the audit log, so without `--paranoia-level` the highest level among the matched rules is used, which is a lower bound.
