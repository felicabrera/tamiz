# 0002. License the project under Apache 2.0

- Status: Proposed (working default, waiting for maintainer confirmation)
- Date: 2026-12-18

## Context

OWASP CRS, ModSecurity, libmodsecurity and Coraza are all Apache 2.0. Tamiz renders configuration for them, ships CRS-derived test data and may embed Coraza in its binary. The candidate base models (ADR 0007) are Apache 2.0 as well.

## Decision

Code, documentation, the dataset and TamizBench are released under the Apache License 2.0. Model weights are released under Apache 2.0 when the base model license allows it; any restriction inherited from a base model is stated in the model card.

## Consequences

The license matches the ecosystem and includes an explicit patent grant. Contributions are accepted under the same license (see `CONTRIBUTING.md`). Third-party material (for example payload lists) can only be included when its license is compatible; this is checked and recorded per source.
