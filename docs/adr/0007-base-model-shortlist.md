# 0007. Base model shortlist

- Status: Proposed (the final choice is made in Phase 4 with TamizBench numbers)
- Date: 2026-12-18

## Context

The target is useful inference on CPU only with 8 GB of RAM, so the model must be between roughly 0.5B and 4B parameters, be good at code and structured output, and have a permissive license. Training starts on Apple Silicon (mlx-lm) and must be portable to CUDA (PEFT, Unsloth).

## Decision

Shortlist. Every license below was read as `apache-2.0` from the official Hugging Face model card on 2026-12-18 (see `docs/research/2026-12-state-of-the-art.md`); it is checked again at training time:

- Qwen3.5 0.8B, 2B and 4B (March 2026). Hybrid architecture with Gated DeltaNet layers: support in mlx-lm, llama.cpp (including GBNF grammars) and Unsloth must be verified.
- Gemma 4 E2B and E4B (March 2026). Official QAT Q4_0 GGUF builds exist, which helps the CPU-only target.
- IBM Granite 4.0 Micro and Granite 4.1 3B.
- Qwen3-4B-Instruct-2507 as a conventional transformer fallback with mature tooling.

Qwen4 is so far only available as 35B-A3B; a small Qwen4, if released before Phase 4, joins the shortlist.

Two or three of these are fine-tuned in Phase 4 and compared on TamizBench, latency and memory.

## Consequences

The project does not commit to an architecture before measuring. Hybrid architectures may be faster on long contexts, which Tamiz does not need (prompts are a few hundred tokens), so tooling maturity weighs more than context length.
