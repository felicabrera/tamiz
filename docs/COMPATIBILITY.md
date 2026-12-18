# Compatibility matrix

## Model releases

No model has been released yet. Each release adds a row:

| Model | IR schema | Dataset | TamizBench | Base model (revision) | Engines | CRS |
| --- | --- | --- | --- | --- | --- | --- |

## Harness targets

The harness pins one version of each engine and three CRS versions. Pins live in `harness/versions.env`.

| Engine | Pinned version | Connector or host |
| --- | --- | --- |
| ModSecurity 2 | 2.9.16 | Apache httpd 2.4 (Rocky Linux 9 package) |
| libmodsecurity 3 | 3.0.18 | nginx 1.30.x with ModSecurity-nginx 1.0.5 |
| Coraza | 3.8.2 | Go `net/http` middleware (`coraza/v3/http`), in process and as a reverse proxy |

| CRS | Notes |
| --- | --- |
| 3.3.10 | last 3.3.x release; requires libmodsecurity 3.0.16 or later |
| 4.25.2 | current LTS line |
| 4.31.0 | latest; `tx.allowed_methods` and `tx.allowed_http_versions` are pipe-delimited |
