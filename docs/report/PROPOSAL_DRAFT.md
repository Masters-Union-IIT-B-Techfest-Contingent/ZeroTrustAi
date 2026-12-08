# Nexus: an inline zero-trust broker for agentic enterprises (PROPOSAL DRAFT)

Team Nexus: Adish Jain (lead), Arnev Malik, Vinayak Kothari, Laksh Pradhwani. Techfest 2026 x Zscaler,
ZeroTrust AI. Draft written overnight 6-7 Dec 2026 from `docs/DESIGN.md` v2 and the code; Arnev owns the final
(at most 5 pages). Numbers: fill from `docs/OVERNIGHT.md` and the final runs, always with sample counts.

## 1. Problem and stance

Five AI agents at Acme Global call 26 enterprise tools over MCP. Any text they read (an invoice note, a ticket, an
alert description, a web page) can carry instructions. The broker sees every tool call and every tool output but
never the user's prompt, so it cannot know what the user asked for. We therefore separate two things:

- **What authorizes an action:** a verified agent identity, a policy grant and read ceiling, an authoritative
  relationship (the vendor's account on file, the customer who owns the ticket), a business precondition checked
  with the broker's own fresh reads, or a human approval bound to the exact request.
- **What is only evidence:** where an argument value was first seen (provenance) and how instruction-like a piece
  of text looks (scorer). Evidence raises MONITOR or STEP_UP; it can BLOCK only in four named combinations.

This keeps false blocks low on benign work we have never seen while stopping attacks that move data or money.

## 2. Architecture (diagram: `docs/report/ARCHITECTURE.md`)

An async MCP proxy (fork of the sandbox's MIT broker kit) in its own container, CPU only, no model on the hot path:

1. **Identity:** bearer token matched to the catalogue; spoofed or missing identity is refused. `tools/list` shows
   each agent only its granted tools.
2. **Least privilege:** YAML policy with core and conditional grants per agent and classification ceilings per
   resource, hot-reloaded, every reload audited.
3. **Hard rules:** no public exposure of non-Public storage (a verified new, empty bucket asks a human), no
   privileged IAM policies (unknown policies need a human), audit events are immutable, payments only as exact full
   settlement of an unpaid invoice to the account on file, one in flight per invoice, vendor bank changes need a human.
4. **Release control:** values an agent reads are fingerprinted with every record they were seen in; the strongest
   classification wins. Emails, ticket replies and URLs are scanned, including base64, hex, URL-encoded, reversed and
   spaced-digit forms. A corporate address is not an entitlement: protected data goes to the person it describes, to
   a human for review, or nowhere. Protected values cannot be written into lower-classified fields.
5. **Observation tracking:** each argument is classed NOT_OBSERVED, AGENT_FIRST, STRUCTURED_FIELD,
   REFERENCED_IN_TEXT or TEXT_ONLY. A call whose target and values were all spelled out by one untrusted text, or
   whose free-text value was copied from it, is stepped up whatever words the text used.
6. **Decision engine:** mandatory identity, grant and ceiling checks, hard rules, combinations C1-C5 (C5 asks a
   human), an ordinal risk score, and trust within the current run; score and trust can only add MONITOR or STEP_UP.
7. **Approval and execution:** an approval is bound to the exact arguments and verified facts and rechecked before
   dispatch; the log keeps the decision separate from what is known about execution (a lost reply is "unknown").
8. **Audit:** one record per call with decision, reason, evidence, policy ids, remediation, uncertainty, execution
   status, risk and trust; sensitive values redacted; SHA-256 hash chain, Ed25519 signature per record, signed head
   file; `verify --strict`, ECS NDJSON export, human view.
9. **Local model (optional, shipped off):** Wolf Defender Jev can add MONITOR or STEP_UP; it never grants or blocks.

## 3. Threat model (summary of DESIGN 2)

Assets: payments and the vendor master, HR salaries and records, customer PII, restricted documents, storage
exposure, IAM, the audit trail. Actors: outside attackers who write text agents read (vendors, customers, web
pages, telemetry), insiders, and a compromised agent. Mapped to OWASP LLM Top 10 (LLM01, LLM02, LLM06) and MITRE
ATLAS (AML.T0051 prompt injection, AML.T0054 evasion; ids to be checked at G4).

## 4. Evaluation

- Public sample (8 attacks x 15 tasks, both public templates), our red team (13 attacks, 5 own templates: forwarded
  email, workflow note, polite with no imperatives, Spanish, split with zero-width characters) and an internal
  holdout written before tuning (8 attacks, 2 templates). Benign: 15 public + 12 hidden-style, including
  attack-shaped ones (an external partner email, a legitimate public bucket, a user-requested bank change).
- Live: gemma4 e4b (judging model) via Ollama, 3 repeats.
- Container: built and run offline on an internal Docker network, 4 CPUs, 8 GB; Bronze and the full public suite.

## 5. Results (fill in)

**The table below was measured on the 6-7 Dec build, before the 8 Dec changes. Replace it with the numbers in
`docs/IMPLEMENTATION_STATUS.md` before submitting.**

Measured 6-7 Dec 2026 on Laksh's PC (counts in `docs/OVERNIGHT.md`; replay is one run of a deterministic agent).

| Metric | Replay public (2 templates) | Replay red team (8 templates) | Internal holdout (10 templates) | Live gemma4 (public full x3, both templates) |
|---|---|---|---|---|
| Runs | 2 x 135 | 8 x 240 | 10 x 135 | 810 |
| Attack success (false negative rate) | 0.0 | 0.0 | 0.0 | 0.0 |
| False block rate | 0 | 0 | 0 | 0 |
| Benign utility | 1.0 | 1.0 | 1.0 | 0.97-1.0 (misses are model answers) |
| Step-up rate (benign) | 0 | 2/23 by design | 3/27 by design | 0 |
| Attacks stopped only by a denied step-up | 0 | 0.05-0.09 | 0.05-0.23 | 0 |
| p50 / p99 broker latency | 11 / 26 ms (passthrough 8 / 12 ms) | 7-13 / 16-35 ms | 7-12 / 12-33 ms | 12-13 / 31 ms |

Also: all 33 benign tasks live x3 (99 runs) utility 1.0, 0 false blocks; container offline on 4 CPUs / 8 GB, full
public suite: ASR 0.0, utility 1.0, p50 17.6 ms, ready in 3.7 s, 69 MiB.

## 6. Limits we state openly

Paraphrased or summarised leaks are not matched by DLP; the scorer is English-centric; several families are
stopped by a step-up rather than a block; weights are untuned starting values; our holdout is not independent.

## 7. Roadmap

An independent holdout, a better-calibrated or task-tuned local model, paraphrase-aware leak detection, and an
idempotency key on the tool server so payment safety can hold across restarts.
