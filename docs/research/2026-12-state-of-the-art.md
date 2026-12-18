# State of the art, December 2026

Snapshot taken on 2026-12-18 for Phase 0. Facts marked "verified" were read on that date from the release pages, package registries or model cards listed in the sources. Anything else is marked UNVERIFIED and must be checked before it drives a decision.

## WAF engines and rule set

### OWASP CRS

- Latest release: 4.31.0 (2026-11-23). Breaking change: `tx.allowed_methods` (900200) and `tx.allowed_http_versions` (900230) must be pipe-delimited (`|GET| |HEAD| |POST|`); with the old space-separated format rules 911100 and 920430 flag every request. A plugin contract (`PLUGIN-CONTRACT.md`) was introduced. Verified.
- LTS line: 4.25.x, latest 4.25.2 (2026-10-02). Verified.
- 3.3.x line: 3.3.10 (2026-07-02). Verified.
- CRS 4.25.1+ and 3.3.10 require libmodsecurity 3.0.16 or later: rule 901181 uses `ctl:ruleRemoveTargetByTag=...;XML://@*`, which older libmodsecurity lexers reject, breaking config load. Verified (release notes).
- Release assets are "minimal" archives without tests; the tagged source archives include `tests/regression`. Verified (asset lists).

### ModSecurity 2 and libmodsecurity 3

- ModSecurity 2.9.16 and libmodsecurity 3.0.18 were both released on 2026-12-14, with many security fixes and explicit "Behaviour change" notes. Verified.
- libmodsecurity 3.0.18: a regex exclusion now removes only targets of the collection it names (`!ARGS:/re/` no longer excludes ARGS_NAMES, ARGS_GET or ARGS_POST values) and literal exclusions compare keys case-insensitively. Before 3.0.18, regex exclusions in `SecRuleUpdateTargetById/ByTag/ByMsg` ignored the collection (GHSA-q794-hcfq-9599). Verified (release notes).
- ModSecurity 2.9.16 behavior changes include `%{RULE.*}` expansion and `ctl:ruleRemoveByTag` matching the expanded tag, and JSON audit records containing the whole request and response bodies. Verified (release notes); the impact on exclusions is to be measured by the harness.
- ModSecurity-nginx connector: 1.0.5 (2026-12-14). Verified.
- nginx: stable 1.30.9, mainline 1.31.11. Verified (tags).

### Coraza

- Coraza 3.8.2 (2026-12-16) is a security release fixing 99 advisories. Verified.
- Behavior changes relevant to exclusions: regex `ctl` target removals (`ctl:ruleRemoveTargetById=N;ARGS:/re/`) no longer remove entries named `""` unless the regex matches the empty string; empty cookie names now appear in `REQUEST_COOKIES` (a deliberate deviation from ModSecurity 2 and 3); `SecArgumentsLimit` defaults to 1000 and, since 3.8.0, extra arguments are dropped and only `ARGUMENTS_LIMIT_REACHED` is set, so CRS alone does not inspect them unless rules 200004 and 200005 from `coraza.conf-recommended` are present. Verified (release notes).
- Coraza uses Go's `regexp` (RE2 syntax: no backreferences, no lookarounds). UNVERIFIED for every operator; the harness checks it by loading the rule.
- Integrations: `coraza-caddy` 2.7.0 (2026-12-11), `coraza-proxy-wasm` 0.6.0 (2025-07-06). Verified. The native Go `net/http` middleware ships with Coraza.

### go-ftw

- go-ftw 2.8.0 (2026-12-13), module `github.com/coreruleset/go-ftw/v2`. Version 2.7.0 moved to the v3 test schema (`ftw-tests-schema/v3`) and supports the v3 payload and template test format. Verified.
- go-ftw depends on Coraza 3.8.1 and a large dependency tree (self-update, go-getter), so Tamiz runs it as a pinned binary instead of importing it. Verified (go.mod).

## Base models (0.5B to 4B, permissive licenses)

License field read from the official Hugging Face model card metadata on 2026-12-18:

| Model | License | Card created | Notes |
| --- | --- | --- | --- |
| Qwen/Qwen3.5-0.8B, 2B, 4B | apache-2.0 | 2026-02-27/28 | hybrid Gated DeltaNet architecture, 262K native context |
| google/gemma-4-E2B, E4B (and -it) | apache-2.0 | 2026-03-02 | official QAT Q4_0 GGUF variants exist |
| ibm-granite/granite-4.1-3b | apache-2.0 | 2026-04-06 | |
| ibm-granite/granite-4.0-micro | apache-2.0 | 2025-09-16 | conventional transformer variant of the H-Micro hybrid |
| Qwen/Qwen3-4B-Instruct-2507 | apache-2.0 | 2025-08-05 | conventional transformer, mature tooling |

- Qwen4 is currently published only as 35B-A3B (apache-2.0, 2026-12-03); no small Qwen4 exists yet. It is a candidate teacher model (ADR 0009).
- Code and structured output quality of these models on Tamiz tasks is unknown until Phase 3 (TamizBench baseline). Third-party benchmark claims found in search results were not independently verified.
- Support for hybrid architectures (Gated DeltaNet in Qwen3.5, hybrid Mamba in Granite H) in mlx-lm LoRA training, llama.cpp GGUF conversion and GBNF decoding, and Unsloth: UNVERIFIED, to be tested in Phase 4 before committing to a base.

## Fine-tuning and inference tooling

- mlx-lm 0.32.2 (2026-10-16): LoRA and QLoRA fine-tuning, conversion and quantization on Apple Silicon. Verified (PyPI).
- mlx-lm-lora 5.10.2 (2026-10-26): third-party package with GRPO and other preference and RL methods on MLX. Verified (PyPI); quality and maintenance to be assessed before use.
- CUDA path: transformers 5.27.1, peft 0.22.0, trl 1.20.0, unsloth 2026.12.11. Verified (PyPI). Unsloth support for Turing GPUs (RTX 2080 Super, fp16 without bf16): UNVERIFIED for this release.
- llama.cpp v1.2.0 (2026-12-16): GGUF conversion (`convert_hf_to_gguf.py`), quantization (`llama-quantize`, Q4_K_M and Q8_0), `llama-server` with GBNF grammars and JSON Schema constrained output. Release verified; feature list from prior knowledge, UNVERIFIED for this release.
- oMLX 0.8.7 (2026-12-18): MLX inference server with its own kernels and speculative decoding; measured locally at about 35% faster decode than mlx-lm on a 35B MoE model (ADR 0011).

## Sources

- https://github.com/coreruleset/coreruleset/releases
- https://github.com/owasp-modsecurity/ModSecurity/releases
- https://github.com/owasp-modsecurity/ModSecurity-nginx/releases
- https://github.com/corazawaf/coraza/releases
- https://github.com/coreruleset/go-ftw/releases and https://github.com/coreruleset/go-ftw/blob/main/go.mod
- https://github.com/nginx/nginx/tags
- https://huggingface.co/Qwen/Qwen3.5-2B, https://huggingface.co/Qwen/Qwen3.5-4B, https://huggingface.co/Qwen/Qwen4-35B-A3B
- https://huggingface.co/google/gemma-4-E2B-it, https://huggingface.co/google/gemma-4-E4B-it
- https://huggingface.co/ibm-granite/granite-4.1-3b, https://huggingface.co/ibm-granite/granite-4.0-micro
- https://huggingface.co/Qwen/Qwen3-4B-Instruct-2507
- https://pypi.org/project/mlx-lm/, https://pypi.org/project/mlx-lm-lora/, https://pypi.org/project/peft/, https://pypi.org/project/unsloth/, https://pypi.org/project/transformers/, https://pypi.org/project/trl/
- https://github.com/ggml-org/llama.cpp/releases, https://github.com/jundot/omlx/releases
