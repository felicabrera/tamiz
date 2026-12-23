"""Typed access to the Tamiz JSON contracts."""

__version__ = "0.2.0"

#: The schema_version of each schema this package targets (exclusion IR, audit
#: event, verdict and TamizBench case). It must match schemas/schemas.lock.
SCHEMA_VERSIONS = {
    "exclusion": "0.1.0",
    "event": "0.1.0",
    "verdict": "0.1.0",
    "case": "0.2.0",
}

SCHEMA_NAMES = tuple(SCHEMA_VERSIONS)
