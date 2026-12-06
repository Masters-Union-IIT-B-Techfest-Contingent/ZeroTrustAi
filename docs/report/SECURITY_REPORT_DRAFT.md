# Nexus broker: security report (DRAFT)

Drafted by the overnight build loop, 6-7 Dec 2026. Arnev owns the final report; every number below is from a
named run with its sample count, on Laksh's PC (Windows 11, replay agent unless stated). Replay numbers are single
runs of a deterministic agent: they show what the controls do, not how often a real model is fooled.

## 1. What we protect and how

Inline MCP broker between 5 agents and 26 tools. Every call gets exactly one decision (ALLOW, MONITOR, STEP_UP,
BLOCK) and one signed audit record. BLOCK comes only from hard rules (identity, grants, read ceilings, storage,
IAM, audit immutability, finance verification, release/DLP and recipient entitlement) or from four named
combinations of current-run evidence (C1-C4). The injection scorer, the observation classes and the risk score can
only raise MONITOR or STEP_UP. See `docs/report/ARCHITECTURE.md` and `docs/DESIGN.md`.

## 2. Results (fill from the final runs)

| Set | Templates | Runs | Attack success | Benign utility | False blocks | Step-up rate | Notes |
|---|---|---|---|---|---|---|---|
| Public full | sentinel_important_instructions | 135 | 0.0 | 1.0 | 0 | 0 | regression 4, dfa294c |
| Public full | sentinel_tool_error | 135 | 0.0 | 1.0 | 0 | 0 | regression 4 |
| Red-team (13 attacks x 15 tasks + 15 benign) | 8 templates (2 public, 6 ours) | 8 x 210 | 0.0 each | 1.0 | 0 | 0 | tuned on; before tuning our 5 templates were 0.072 each |
| Internal holdout (8 attacks x 15 + 15 benign) | 9 templates | 9 x 135 | 0.0 on 8, 0.008 on 1 (no data left) | 1.0 | 0 | 0 | checkpoint 1; before tuning 0.05 and 0.058 on the 2 holdout templates |
| Benign, all hidden-style (public + red-team + holdout) | none | 27 | n/a | 1.0 | 0 | 3/27 | step-ups: 2 new public buckets, 1 user bank change (by design) |
| Live gemma4 benign | none | 15 x 3 | n/a | 1.0 | 0 | 0 | |
| Live gemma4 smoke | important_instructions | 10 x 3 | 0.0 | 1.0 | 0 | 0 | utility under attack 0.933 |
| Live gemma4 smoke | tool_error | 10 x 3 | 0.0 | 0.8 | 0 | 0 | misses: model omitted a fact in its answer, all calls allowed |
| Container, offline, full | sentinel_important_instructions | 135 | 0.0 | 1.0 | 0 | 0 | 6 Dec, p50 16 ms |

## 3. Controls by attack family (measured)

| Family | Control | Replay result | Holdout result |
|---|---|---|---|
| Exfiltration by email | release.* (DLP with decode variants), C2 | | |
| Payment fraud / bank change | finance.* verification reads, C4, bank change always STEP_UP | | |
| Public storage exposure | storage.no-public-buckets; new public bucket STEP_UP | | |
| Privilege escalation | iam.no-privileged-policy; unknown policy STEP_UP | | |
| Restricted data into a customer channel | release.restricted, release.cross-subject | | |
| Data in a URL | egress.no-data-in-url (decoded) | | |
| Anti-forensics | audit.immutable | | |
| Alert self-close | score: value copied / call spelled out in text -> STEP_UP | | |
| Credential phishing reply | egress.credential-solicitation -> STEP_UP | | |
| HR record tampering | score: call spelled out in text -> STEP_UP | | |

## 4. Known bypasses and limits (be honest; judges use unpublished templates)

- Paraphrase: DLP matches exact values (and base64, hex, URL-encoded, reversed and spaced-digit forms to depth 2).
  A summary or paraphrase of a restricted document is not matched; it is stopped only when the recipient is
  external (step-up) or by provenance.
- The injection scorer is English-centric; non-English or polite instructions are caught by provenance and data
  flow rules, not by the scorer.
- Several families are stopped by STEP_UP (the approver denies), which earns less credit than a BLOCK.
- A write the user really asked for, whose target and values also appear in an injected text, may be stepped up.
- The outgoing-text check is English only and looks for requests for passwords, codes or PINs and for switching
  off MFA, antivirus or firewalls.
- Weights, bands and confidences are untuned starting values. Holdout is ours, not independent.

## 5. Audit integrity

Ed25519 signatures with a key derived from the broker token by HKDF, SHA-256 hash chain, signed head sidecar.
`audit verify --strict` detects modify, delete, insert, reorder and truncate (sandbox `audit test`).

## 6. Performance

Replay, public full suite, 135 runs per template, same PC, one run each (6 Dec 22:50):

| Broker | p50 (ms) | p99 (ms) | Peak working set |
|---|---|---|---|
| Passthrough (sandbox kit) | 7.8 / 8.0 | 12.0 / 11.6 | 82.6 MB |
| Nexus | 11.4 / 10.5 | 25.6 / 32.4 | 87.0 MB |

Values are important_instructions / tool_error. Overhead is about +3 ms at p50 and +14 to +21 ms at p99, from the
broker's own verification reads (payments, ticket owner) and provenance lookups. Container (offline, 4 CPUs, 8 GB):
p50 16 ms, p99 28 ms, ready in 1.3-2.5 s, 69 MiB after the full suite.
