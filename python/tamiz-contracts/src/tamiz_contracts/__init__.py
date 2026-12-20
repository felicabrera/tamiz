"""Typed access to the Tamiz JSON contracts."""

__version__ = "0.2.0"

#: The schema_version of the schemas this package targets (exclusion IR,
#: audit event, verdict and TamizBench case). It must match schemas/schemas.lock.
SCHEMA_VERSION = "0.1.0"

SCHEMA_NAMES = ("exclusion", "event", "verdict", "case")
