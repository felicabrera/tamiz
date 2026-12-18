# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub Security Advisories ("Report a vulnerability" in the Security tab of this repository). Do not open public issues for security problems.

Relevant reports include, for example:

- An exclusion produced or accepted by Tamiz that lets a known attack through while the harness reports it as safe.
- Rendering bugs that produce SecLang different from the validated intermediate representation.
- Parser bugs that crash or hang on crafted audit logs.
- Vulnerabilities in the CLI, the harness images or the release artifacts.

Vulnerabilities in ModSecurity, libmodsecurity, Coraza or OWASP CRS themselves should be reported to those projects.

## Supported versions

Until 1.0 only the latest release receives fixes.
