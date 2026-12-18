# Contributing to Tamiz

Thanks for your interest. Tamiz is in early development; issues and discussions about WAF tuning cases, CRS false positives and engine differences are especially welcome.

## Development setup

- Go 1.26 or newer.
- [uv](https://docs.astral.sh/uv/) and Python 3.13 for the Python packages.
- Docker with Compose v2 for the harness engines.

```sh
make build
make test
make lint
```

## Pull requests

- Keep commits atomic and use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`, `test:`, `chore:`, `ci:`, `build:`, `refactor:`, `perf:`, `revert:`. Breaking changes use `!` (for example `feat!: rename exclusion scope fields`).
- Add tests with every change. Parser changes need a fixture produced by the harness or written by hand; never commit real production logs.
- Changes to anything under `schemas/` need a version bump in the schema and an entry in `CHANGELOG.md` (see `VERSIONING.md`).
- Claims about SecLang, CRS or engine behavior must be backed by the engine source, official documentation or a harness test. Otherwise mark them `UNVERIFIED`.
- Major design changes need an ADR in `docs/adr/`.

## Data

Do not submit logs, payloads or datasets that come from third parties or from systems you do not own. Sanitized examples from your own systems are welcome when you have the right to publish them under Apache 2.0.

## License

By contributing you agree that your contributions are licensed under the Apache License 2.0.
