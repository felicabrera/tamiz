# 0012. Versioning and release policy

- Status: Accepted
- Date: 2026-12-18

## Context

Tamiz releases code, a schema that models are trained on, a dataset, a benchmark and several model formats. They change at different speeds and a result is only reproducible if all of their versions are known.

## Decision

The policy is described in [VERSIONING.md](../../VERSIONING.md). In short:

- Model names state generation and size only (`Tamiz1-2B`). A new generation means a new base model family or a breaking IR change; everything else is a point release (`Tamiz1.1-2B`).
- The CLI, each schema, the Python packages, the dataset and TamizBench have independent SemVer versions, below 1.0 until the first public model.
- Every IR document carries `schema_version`; every verdict carries `schema_version` and `harness_version`.
- release-please drives changelogs and tags from Conventional Commits; GoReleaser builds signed-provenance binaries; each model release publishes a manifest with all versions, hashes and compute cost.
- Tests fail when a schema file changes without a version bump.

## Consequences

Any number in the benchmark or model card can be traced to exact code, data and engine versions. Releases need slightly more ceremony.
