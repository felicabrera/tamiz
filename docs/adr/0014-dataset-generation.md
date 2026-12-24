# 0014. Dataset generation, labels and splits

- Status: Accepted
- Date: 2026-12-23

## Context

ADR 0009 requires training data to be synthetic, traced and accepted by the harness. The generator has to produce false positives that look like the ones operators see, including JSON, multipart and SOAP bodies, together with attacks the model must refuse to exclude, and without teaching the model the cases of TamizBench.

## Decision

### Traffic

- `python/tamizgen` holds hand-written traffic templates: an application, an endpoint, and a function that fills its fields from seeded value generators (free text, HTML, SQL, shell commands, tokens, cookies, URLs). A template is legitimate by construction. The applications imitate kinds of software (a help desk, a CMS, an identity provider), and every host is under `.example`.
- A template and a seed produce one cluster: one to three requests to the same endpoint. The requests are sent to real engines at PL1 to PL4, and only those CRS blocks are kept.
- Attacks are textbook payloads placed in one field of the same endpoints, plus requests for files that scanners look for. Half of them keep the usual values in the other fields, so that plain neighbors do not give the attack away. A copy with plain values in the other fields must also be blocked and detected, which shows that the payload is what the engine sees. Fields that legitimately hold code, markup, queries or patterns never carry a payload, because the label would be a guess.

### Labels

- The decision comes from how the request was made: a template request is legitimate, an attack request is an attack.
- The exclusion comes from a rule-based oracle. It excludes each matched target for the rules that matched it, scoped by host, path and method, with an anchored regex for path segments that hold identifiers. The method rule 911100 has no target to remove, so it is removed for that path and method only.
- The harness must accept the answer: it clears every request and no attack outside the scope loses a detection. A rejected answer is dropped and counted, never repaired by hand.
- A cluster is kept only when the matches shown are enough to clear it and repeated replays report the same matches. Coraza reports one match per rule and request, in an order that changes, so a second field that trips the same rule is invisible in the event. Asking for it would reward guessing. Real operators solve these in several steps; examples of those steps are left for a later version.
- No teacher model is used in this version. Rationales are written from the notes of the template.

### Splits

- Whole applications belong to one split: training, validation or test. The test applications are used only for TamizBench.
- Attack payloads and scanner paths of training, validation and the bench are three separate lists (see the addendum).
- A training example whose rules, targets and path shape are those of a bench case is rejected.
- Rule families are not held out: with real CRS traffic most clusters match several families at once, so holding one out would remove most of the data. Results per family are reported instead. This narrows ADR 0009, which asked for both.

### Records

- `schemas/example.schema.json` defines an example: requests, the events the engine wrote, the answer and the provenance (generator and version, template, seed, engine version, label source, harness version of the verdict).
- Local paths, transaction ids and timestamps of the generating machine are normalized in the events.

## Consequences

The same seed, generator version and pins regenerate an example, and every label can be checked again. The traffic is only as varied as the templates, so the score on real cases of the bench and the private holdout is what tells whether it is realistic enough. The oracle writes uniform rationales; a teacher can vary them later under the rules of ADR 0009.

## Addendum, 2026-12-24: attack variety

The first model trained on dataset 0.1.0 (Granite 4.1 3B) got every sampled validation decision right, and then called attacks legitimate on TamizBench when one field of a normal request carried a payload of a kind it had not seen. The training attacks came from 24 payloads in 6 families, and validation used the same list, so validation measured memory.

`tamizgen` 0.2.0 changes this:

- Training has 13 kinds of attacks, among them template injection, Java expressions and lookups, server-side JavaScript, NoSQL, LDAP and header injection, with several times more payloads and scanner requests.
- Validation has its own payloads and scanner paths. A test checks that the three lists share nothing and that no training payload is contained in a bench payload or the reverse.
- In part of the attacks the payload follows the usual value of the field instead of replacing it.
- Methods alone are not used as evidence of an attack: a PATCH or DELETE to an administration path can be legitimate.

This change was prompted by results on TamizBench 0.2.0, so that version of the bench is no longer a blind test of later models for these families. Results say so, and the private holdout of real traffic is the independent check.
