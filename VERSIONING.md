# Versioning and release policy

Tamiz ships several artifacts that change at different speeds. Each one has its own version, and every output records the versions that produced it, so any result can be traced and reproduced. The decision record is [ADR 0012](docs/adr/0012-versioning-and-releases.md).

## Model names

Model names say only the generation and the size, in the style of `Qwen3-4B`:

- `Tamiz1-2B`, `Tamiz1-4B`: first generation, two sizes.
- `Tamiz1.1-2B`: a point release of the same generation.
- `Tamiz2-4B`: the next generation.

Format repositories on Hugging Face add one plain word: `Tamiz1-2B-GGUF`, `Tamiz1-2B-MLX`. No date codes and no internal suffixes.

- A new generation means a different base model family, or a breaking change in the exclusion IR that the model emits.
- A point release covers everything else: new or cleaner data, newer CRS and engine pins, a better training recipe. Point releases are also tagged on Hugging Face (`v1.1`).
- Hugging Face repositories are never overwritten: each release is a git tag on the model repository.

## Independently versioned lines

All lines use [Semantic Versioning](https://semver.org/) and stay below 1.0 until the first public model release.

| Line | Where the version lives | Bumped when |
| --- | --- | --- |
| `tamiz` CLI and harness | git tags `vX.Y.Z`, `tamiz version` | any release of the Go code |
| Exclusion IR schema | `schemas/exclusion.schema.json`, `schema_version` field of every IR document | the IR changes; a major bump is a breaking change for models |
| Audit event schema | `schemas/event.schema.json`, `schema_version` field | the normalized event changes |
| Verdict schema | `schemas/verdict.schema.json`, `schema_version` field; verdicts also carry `harness_version` | the verdict changes |
| Dataset example schema | `schemas/example.schema.json`, `schema_version` field | the example format changes |
| Python packages | `pyproject.toml` of each package, tags `<package>-vX.Y.Z` | any release of the package |
| Dataset | Hugging Face dataset tags `v0.1`, `v0.2` (below 1.0 until the first public model) | new data, new splits or new labels |
| TamizBench | Hugging Face tags `v0.1`, `v0.2` (below 1.0 until the first public model); the case schema has its own `schema_version` | cases, prompt, protocol or scoring change |

Benchmark scores are comparable only within one TamizBench version. Results always state the bench version, and old versions stay available.

## Release mechanics

- Commits follow Conventional Commits. release-please opens a release pull request with the changelog; merging it creates the tag.
- GoReleaser builds the `tamiz` binaries for macOS, Linux and Windows, publishes them with checksums, an SBOM and build provenance attestations, and pushes the container image to GHCR.
- Each model release publishes a manifest (`release-manifest.json`) on GitHub and Hugging Face with: base model repository and revision SHA, training config hash, dataset revision, harness version, engine and CRS pins, metrics, and compute time and cost.
- [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) lists, for each model release, the IR schema, dataset revision, bench version and supported engines and CRS versions.
