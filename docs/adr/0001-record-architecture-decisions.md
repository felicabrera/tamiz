# 0001. Record architecture decisions

- Status: Accepted
- Date: 2026-12-18

## Context

Tamiz combines security engineering, a verification harness and model training. Decisions in one area (for example the exclusion IR) constrain the others for a long time, and the project is meant to be reviewed and reproduced by people outside it.

## Decision

Every major decision is recorded as an ADR in `docs/adr/`, numbered sequentially, with status, date, context, decision and consequences. Records are not edited after acceptance except for status changes; a new record supersedes an old one.

## Consequences

Reviewers can see why the project looks the way it does. Writing an ADR adds a small cost to every structural change, which is intended.
