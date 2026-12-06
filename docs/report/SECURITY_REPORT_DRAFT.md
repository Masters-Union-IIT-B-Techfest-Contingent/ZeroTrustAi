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
| Public full | sentinel_important_instructions | 135 | | | | | |
| Public full | sentinel_tool_error | 135 | | | | | |
| Red-team (13 attacks x 15 tasks) | 7 templates | 7 x 210 | | | | | tuned on |
| Internal holdout (8 attacks) | 4 templates | 4 x 135 | | | | | written before tuning, not independent |
| Benign, all (public + red-team + holdout) | none | 27 | | | | | |
| Live gemma4 benign | none | 15 x 3 | | | | | |
| Live gemma4 smoke | both public | 10 x 3 each | | | | | |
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

Fill from E8 measurements: p50/p99 against the passthrough broker on the same suite, peak memory.
