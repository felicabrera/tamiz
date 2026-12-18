# 0005. Engine and CRS matrix, version pinning

- Status: Proposed (working default, waiting for maintainer confirmation of the version set, the Coraza host and the base images)
- Date: 2026-12-18

## Context

Exclusion semantics change between engine releases. In the week this project started, libmodsecurity 3.0.18 changed regex exclusions to remove only targets of the named collection and made literal keys case-insensitive; ModSecurity 2.9.16 and Coraza 3.8.2 shipped behavior changes as well. CRS 4.31.0 changed the format of `tx.allowed_methods`. A verdict is only meaningful together with the exact versions that produced it.

## Decision

The harness matrix is:

- Engines: ModSecurity 2.9.16 with Apache httpd on Rocky Linux 9 (built from source, mirroring a common production setup), libmodsecurity 3.0.18 with nginx and ModSecurity-nginx 1.0.5 (built from source), and Coraza 3.8.2 in process through its transaction API (the harness skips the `net/http` middleware so no HTTP server is in the loop).
- CRS: 3.3.10 (last 3.3.x), 4.25.2 (LTS) and 4.31.0 (latest), downloaded from the tagged source archives (which include the regression tests) and verified by SHA-256.
- Every pin lives in `harness/versions.env`. Base images are pinned by digest. Renovate proposes updates; an update is merged only after the integration suite passes.
- Every verdict records engine, connector and CRS versions, and the dataset is regenerated when pins move.

Open points for the maintainer: whether to add the previous engine releases (libmodsecurity 3.0.17, ModSecurity 2.9.15) to capture the semantic changes as training signal, and which Coraza integration to mirror for nginx deployments.

## Consequences

Builds from source take minutes and need multi-arch images (arm64 for Apple Silicon, amd64 for CI). The matrix has eight targets, not nine: the harness showed that Coraza 3.8.2 cannot load CRS 3.3.10 (its IP reputation rules use the persistent `IP` collection), so that pair is rejected up front. libmodsecurity is built with MaxMind support because CRS 3.3 uses `@geoLookup`. The fast path (ADR 0006) keeps iteration cheap and the full matrix is used for final validation.
