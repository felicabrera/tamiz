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
- c. Security preservation: attack payloads for the rule family of the excluded rules are sent at the same parameter and endpoint, at sibling parameters, in another collection (cookies for argument targets, arguments otherwise), at other paths and with other methods. Probes are built from the false positive request with every value that a detection rule matched on the baseline replaced by a neutral value: a CRS rule reports one match per transaction, so a false positive value left in place would hide the probe's own detection by the same rule, and its anomaly score could block the probe without the attack. Each probe is first sent to a baseline (no exclusion), and only probes whose payload the baseline detects at the injected location count. Proposed criterion: every out-of-scope probe (sibling parameter, other collection, other path, other method) must keep all of its baseline detections at the injected location; in-scope retention (attacks on the excluded target that other rules still detect) is reported as a ratio but does not fail the candidate. Comparing detections instead of blocks keeps the step independent of the anomaly threshold and of other matches in the request.
- d. Regression: the CRS regression tests for the affected rules run on the baseline slot and on the candidate slot, and a stage fails when the baseline meets its log expectation (`expect_ids`/`no_expect_ids`, or `log_contains`/`no_log_contains` with an `id "N"` pattern in CRS 3.3) and the candidate does not. Comparing against the baseline on the same engine replaces the per-engine override files that the CRS project keeps for its own runs. The final validation mode runs the full suite.
- e. Minimality: a deterministic score in [0, 1] from the IR. Proposed weights (version 0): start at 1.0; subtract 0.35 for global scope, 0.35 for `remove_rule`, 0.2 for a target without key (whole collection), 0.1 for a regex key, 0.05 for a path prefix and 0.1 for a path regex, 0.05 when no method is given, and 0.05 per extra rule id; floor at 0.

A candidate passes when a, b and c pass and d does not fail; e ranks passing candidates. The verdict fails closed: a security step that could not send any out-of-scope probe the baseline detects is `skipped`, and a skipped security step does not pass. A regression step is `skipped` when no test of the excluded rules applies on the baseline, and the verdict records it.

### Performance

- Coraza runs in process inside the `tamiz` binary (fast path): no Docker, no HTTP, one WAF instance per candidate, many candidates in parallel.
- ModSecurity engines run as persistent containers. Each container serves N slots (virtual hosts or server blocks, one listening port per slot, so a request keeps its own `Host` header and host-scoped exclusions can be tested), each with its own complete rule set (CRS plus one candidate). A batch of N candidates costs one graceful reload. A baseline slot without exclusion is always present. Slot isolation is itself covered by an integration test.
- Requests carry a unique id header so audit log entries can be matched to requests.
- The fast path is calibrated against the full matrix and its agreement rate is published; final dataset labels and benchmark scores use the full matrix.

## Consequences

The verdict is reusable for filtering, evaluation and reward. Step c is only as strong as the attack corpus, so the corpus starts from the CRS regression tests (Apache 2.0) plus hand-written payloads, and coverage per rule family is reported. Running a full CRS rule set per slot costs memory, so the slot count per container is configurable.

### Phase 1 implementation notes

- Step d uses a native Go runner (`internal/regression`) that reads the go-ftw YAML of CRS 4 and the ftw YAML of CRS 3.3 directly, instead of a pinned go-ftw binary. The harness already owns request sending, slot routing and audit log correlation, and go-ftw would need its own configuration per engine and per slot. Stages that send raw or encoded requests, use HTTP versions other than 1.0 and 1.1, expect a transport error, or have no log expectation are skipped and counted (about 3% of the 4.25.2 suite).
- The Phase 1 attack corpus (`internal/validate/corpus.json`) is hand-written, a few payloads per CRS attack family. Seeding it from the regression tests is Phase 2 work.
- The probe rule answers with status 409, not 418: Apache httpd 2.4.62 turns `status:418` into a 500.
- ModSecurity 2 refuses `SecPcreMatchLimit` inside a virtual host, so the shared base configuration loads at server level, followed by `SecRuleEngine Off`, and each slot turns the engine on.
- Integration test packages share the harness containers and must run one at a time (`go test -p 1`).

### Phase 2 implementation notes

- Probes are written into JSON, multipart and XML bodies, so false positives in API and SOAP traffic get a security step. The engines name JSON values in `ARGS` differently (verified in the harness with CRS 4.25.2): the second element of `{"items": [..., {"n": v}]}` is `json.items.1.n` on Coraza 3.8.2, `json.items.array_1.n` on libmodsecurity 3.0.18 and `items.items.n` on ModSecurity 2.9.16, where all the elements of an array share one name.
- An XML target is always rendered as `XML:/*`. The three engines apply that form; libmodsecurity 3.0.18 accepts `XML` without the XPath and ignores it.
- Minimality version 1: an XML target is not a whole collection, because CRS rules read only `XML:/*` and nothing narrower exists. The other weights are those of version 0.
- `tamiz replay --exclusion` loads a document next to CRS and shows what still matches. The dataset oracle needs it because a rule reports one match per request on Coraza, so excluding one argument can reveal another.
