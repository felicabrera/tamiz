# Compatibility matrix

## Model releases

No model has been released yet. Each release adds a row:

| Model | IR schema | Dataset | TamizBench | Base model (revision) | Engines | CRS |
| --- | --- | --- | --- | --- | --- | --- |

## Harness targets

The harness pins one version of each engine and three CRS versions. Pins live in `harness/versions.env`.

| Engine | Pinned version | Connector or host |
| --- | --- | --- |
| ModSecurity 2 | 2.9.16 (built from source) | Apache httpd 2.4.62 (Rocky Linux 9 package) |
| libmodsecurity 3 | 3.0.18 | nginx 1.30.9 with ModSecurity-nginx 1.0.5 (Debian trixie) |
| Coraza | 3.8.2 | in process: the harness drives the transaction API directly, with a fixed 200 response, so there is no HTTP server in the loop |

| CRS | Notes |
| --- | --- |
| 3.3.10 | last 3.3.x release; ModSecurity engines only (Coraza rejects its `IP` persistent collection); libmodsecurity must be built with MaxMind or GeoIP support because `REQUEST-910` uses `@geoLookup`; requires libmodsecurity 3.0.16 or later |
| 4.25.2 | current LTS line |
| 4.31.0 | latest; `tx.allowed_methods` and `tx.allowed_http_versions` are pipe-delimited |

## Engine behavior observed in the harness

These were observed while building the harness against the pinned versions. They shape how Tamiz parses logs and tests exclusions, and they may change in other versions.

- ModSecurity 2.9.16 refuses `SecPcreMatchLimit` inside a `VirtualHost` (`modsecurity.conf-recommended` sets it). The harness loads the shared base configuration at server level and turns the engine on per slot.
- Apache httpd 2.4.62 answers a `deny,status:418` rule with a 500. The harness probe rule uses 409.
- Coraza 3.8.2 JSON audit logs have `"data": null` for matched rules; rule ids, messages and targets are in each `error_message` string. Its reported rule line numbers do not match the CRS source files, and it logs request header names in lowercase.
- libmodsecurity 3.0.18 writes the CRS producer component as `OWASP_CRS/4.25.2"` (with a stray quote) and reports line numbers that differ from ModSecurity 2 for the same rule.
- `tx.MatchedRules()` in Coraza also returns `nolog` matches (CRS initialization and paranoia level skips). Tamiz drops them, as Coraza does for audit log part K.
- A regex target in `ctl:ruleRemoveTargetById` (for example `ARGS:/^comm/`) is rejected by libmodsecurity 3.0.18, accepted without effect by ModSecurity 2.9.16, and applied by Coraza 3.8.2. The same target in `SecRuleUpdateTargetById` works on all three. Tamiz therefore refuses regex keys in scoped exclusions for the ModSecurity engines (lint `regex-key-in-ctl`), and `TestRegexKeyInCtl` fails if a pin update changes this.
