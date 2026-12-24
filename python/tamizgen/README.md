# tamizgen

Generates the synthetic data of Tamiz: legitimate traffic and attacks for common applications, fired at real engines, with labels that the harness accepted. The design is in [ADR 0014](../../docs/adr/0014-dataset-generation.md).

```sh
make build            # bin/tamiz
make harness-up       # only for the bench command, which also checks ModSecurity

# synthetic TamizBench cases, different from those already in bench.jsonl
uv run tamizgen bench --bench bench.jsonl --out synthetic.jsonl

# train.jsonl and val.jsonl, without the findings of the bench cases
uv run tamizgen dataset --bench bench.jsonl --bench synthetic.jsonl --out dataset
```

Both commands print how many clusters were dropped and why. The same generator version, seeds and harness pins give the same requests and answers.

- `apps.py`: traffic templates by application, and the split of each application.
- `attacks.py`: attack payloads and scanner paths, separate for training, validation and bench.
- `values.py`: seeded values with the words and characters that make CRS match by mistake.
- `oracle.py`: finds the narrowest exclusion that clears a cluster.
- `generate.py`: labels a cluster and writes examples and cases.
