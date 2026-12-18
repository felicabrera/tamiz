# 0009. Data provenance policy

- Status: Accepted
- Date: 2026-12-18

## Context

The dataset and benchmark will be public. Client logs and third-party data cannot be used, and labels produced by a model can be wrong.

## Decision

- No client logs and no third-party data. Training data is synthetic traffic fired at the real engines of the harness. Sanitized real examples come only from systems the maintainer owns and are marked as such.
- Every example records its provenance: generator and version, traffic template, engine and CRS versions, paranoia level, label source (rule-based oracle or teacher model, with model name and exact revision), and the verdict that accepted it.
- A label is accepted only if it passes the harness.
- Splits avoid leakage by holding out whole rule families and whole applications.
- Teacher models used for public data are official releases with a known license; derivative builds (for example abliterated variants) are only used for local experiments and never for published labels.

## Consequences

Every example can be traced and regenerated. Dataset generation is slower because every label goes through the harness, which is the point.
