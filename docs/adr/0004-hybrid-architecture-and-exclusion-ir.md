# 0004. Hybrid architecture and the exclusion IR

- Status: Accepted
- Date: 2026-12-18

## Context

A 1 to 4B parameter model cannot be trusted to remember SecLang syntax, CRS variable names per version, or engine quirks. Most of the work in diagnosing a false positive is deterministic: parsing the audit log, extracting rule id, target, URI, method and matched data, and looking up the rule text in the CRS release that produced it.

## Decision

Everything deterministic is done in Go code. The model receives a short, structured description of one event cluster (rule, target, method, path, sanitized matched data, rule text, CRS version, engine) and emits a JSON document in the exclusion IR. The IR is validated against `schemas/exclusion.schema.json`, constrained at generation time by a GBNF grammar derived from it, and rendered to SecLang by templates specific to the engine and CRS version.

The IR states intent, not mechanism. Its main fields (version 0.1.0):

- `decision`: `false_positive`, `attack` or `insufficient_evidence`.
- `rationale`: short explanation for the decision.
- `exclusions` (only for `false_positive`): each item has
  - `rule_ids`: the CRS rule ids affected;
  - `action`: `remove_target` (preferred) or `remove_rule`;
  - `target`: `collection` (for example `ARGS`, `REQUEST_COOKIES`, `REQUEST_HEADERS`), optional `key`, and `key_match` (`exact` or `regex`);
  - `scope`: optional `path` (`exact`, `prefix` or `regex`), optional `methods`, optional `host`; an empty scope means global;
  - `justification`.

The renderer chooses the SecLang mechanism deterministically:

- Scoped exclusions become runtime rules placed before CRS, using `ctl:ruleRemoveTargetById` or `ctl:ruleRemoveById`, conditioned on path, method and host.
- Global exclusions become configure-time directives placed after CRS, using `SecRuleUpdateTargetById` or `SecRuleRemoveById`.
- Generated rule ids come from a configurable local range (default starting at 10000; ModSecurity reserves 1 to 99,999 for local use, UNVERIFIED against current CRS documentation and to be confirmed by the maintainer's conventions).

Lints run before rendering: Coraza RE2 compatibility for regex keys and paths (no backreferences or lookarounds), characters that cannot be represented safely in a `ctl` action, unknown collections, and rule ids that do not exist in the target CRS version.

## Consequences

The model's output space is small and checkable, and the same IR renders to every engine and CRS version. Rendering bugs are fixed once in code. The IR becomes a compatibility surface: breaking changes require a new major schema version and, for released models, a new model generation (ADR 0012).
