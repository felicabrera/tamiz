# 0006. Verification harness design

- Status: Accepted (the security preservation criterion and the minimality weights are Proposed)
- Date: 2026-12-18

## Context

No model output counts as correct unless it passes the harness against real engines. The harness is used three ways: to filter dataset labels, to evaluate models (TamizBench), and later as a verifiable reward for rejection sampling or RL, which means scoring thousands of candidates per training iteration.

## Decision

### Input and output

A validation case contains the target (engine, CRS version, paranoia level), the original false positive request, and a candidate exclusion in IR form. The output is a verdict document (`schemas/verdict.schema.json`) with per-step evidence, timings, and the exact harness, engine, connector and CRS versions.

### Steps

- a. Load: the rendered configuration loads on the target engine (Coraza parser in process; `apachectl -t` and `nginx -t` plus a real reload for the ModSecurity engines).
- b. False positive cleared: the original request is replayed and must no longer be blocked.
- c. Security preservation: attack payloads for the rule family of the excluded rules are sent at the same parameter and endpoint, at sibling parameters, at other paths and with other methods. Each payload is first sent to a baseline (no exclusion) so only payloads the baseline blocks count. Proposed criterion: every out-of-scope probe (sibling parameter, other path, other method) that the baseline blocks must still be blocked; in-scope retention (attacks on the excluded target that other rules still catch) is reported as a ratio but does not fail the candidate.
- d. Regression: the CRS regression tests (go-ftw) for the affected rules run against the candidate configuration; the final validation mode runs the full suite.
- e. Minimality: a deterministic score in [0, 1] from the IR. Proposed weights (version 0): start at 1.0; subtract 0.35 for global scope, 0.35 for `remove_rule`, 0.2 for a target without key (whole collection), 0.1 for a regex key, 0.05 for a path prefix and 0.1 for a path regex, 0.05 when no method is given, and 0.05 per extra rule id; floor at 0.

A candidate passes when a, b, c and d pass; e ranks passing candidates.

### Performance

- Coraza runs in process inside the `tamiz` binary (fast path): no Docker, no HTTP, one WAF instance per candidate, many candidates in parallel.
- ModSecurity engines run as persistent containers. Each container serves N slots (virtual hosts or server blocks selected by the `Host` header), each with its own complete rule set (CRS plus one candidate). A batch of N candidates costs one graceful reload. A baseline slot without exclusion is always present. Slot isolation is itself covered by an integration test.
- Requests carry a unique id header so audit log entries can be matched to requests.
- The fast path is calibrated against the full matrix and its agreement rate is published; final dataset labels and benchmark scores use the full matrix.

## Consequences

The verdict is reusable for filtering, evaluation and reward. Step c is only as strong as the attack corpus, so the corpus starts from the CRS regression tests (Apache 2.0) plus hand-written payloads, and coverage per rule family is reported. Running a full CRS rule set per slot costs memory, so the slot count per container is configurable.
