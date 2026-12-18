# 0010. Out-of-band deployment and latency budget

- Status: Accepted (the numeric targets are initial and will be revised after the first measurements)
- Date: 2026-12-18

## Context

The long-term goal is to run Tamiz next to a production WAF and analyze traffic in near real time. ModSecurity and Coraza decide synchronously inside the request path; adding a model there would add seconds of latency and a new failure mode to every request.

## Decision

- Tamiz never sits in the request path. It reads the audit log stream asynchronously and proposes exclusions in suggestion mode. Applying them is a separate, human-approved step (staging in DetectionOnly first).
- Deterministic code groups events by (rule id, target, method, path template) and drops duplicates, so the model is called once per new cluster, not once per request.
- Prompts are short and structured (a few hundred tokens), generation runs without a reasoning phase, and output is constrained by the grammar.
- The sidecar uses a bounded queue with back pressure: under an attack burst it degrades to counting clusters instead of falling behind.
- Initial latency targets per cluster, with a 2B model quantized to 4 bits: p50 under 1.5 s and p95 under 4 s on the M5 Pro development machine; p95 under 15 s on CPU only with 8 GB of RAM.

## Consequences

The WAF's own latency and availability are unaffected by Tamiz. Parsers must be incremental (tail a growing file, tolerate half-written records), which the Phase 1 parsers already implement.
