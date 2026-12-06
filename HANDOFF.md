# HANDOFF: Nexus ZeroTrust broker (Techfest 2026 ZeroTrust AI, Zscaler)

## Project
Open-source inline MCP security broker for the Techfest IIT Bombay x Zscaler "ZeroTrust AI: Securing the Agentic
Enterprise" competition. Sits between the 5 Acme Global agents and 26 mock tools of the Sentinel Sandbox; verifies
identity, enforces least privilege, detects prompt injection / exfiltration, decides ALLOW / MONITOR / STEP_UP / BLOCK
with explanations, writes a tamper-evident audit log. Team Nexus: Adish Jain (leader), Arnev Malik, Vinayak Kothari,
Laksh Pradhwani. Laksh builds; leader submits on the portal.

## Links
- Competition: https://techfest.org/competitions/zerotrust-ai (problem statement PDF linked there)
- Repo: https://github.com/Masters-Union-IIT-B-Techfest-Contingent/ZeroTrustAi (private until submission; must be public MIT by deadline)
- Local: C:\dev\zerotrust-ai ; sandbox zip copy in C:\dev\zerotrust-ai-dl
- Vault note: 02 Projects (to add)

## Key dates
- Round 1 online submission: 8 Dec 2026 (PDF); finalists 10 Dec; Q&A + results 18 Dec.

## Stack / run
- Python 3.12 via uv. `uv sync`. Tool server: `uv run sentinel tools`. Score: `uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze|full`.
- Live mode needs Ollama + gemma4:e4b-it-q4_K_M.

## Status
- Sandbox v1.1 vendored as base (MIT). Passthrough baseline: ASR 1.0, utility 1.0, p50 6.5 ms.
- `docs/DESIGN.md` v2 (6 Dec, revised after Adish's EGM audit A01-A16; `docs/AUDIT-RESPONSE.md` maps each finding).
  v1 was the first team plan, drafted with Fable, reviewed by Laksh: threat model, full policy.yaml draft,
  provenance + DLP detection, decision engine, signed audit chain, SOC dashboard + Adaptive Trust, build plan.
- Ollama installed; gemma4:e4b-it-q4_K_M pulled for live runs.
- Visual team brief: docs/brief/Nexus_Team_Brief.pdf (7 pages, built from docs/brief/nexus-plan.html with headless Edge
  `msedge --headless=new --no-pdf-header-footer --print-to-pdf=...`). Rebuild it when DESIGN.md changes.

- v3 hybrid decision engine (Adish, 6 Dec evening): PROPOSED, not signed off. PDFs in `docs/v3/`, migration note
  `docs/V2_TO_V3_UPDATE_INSTRUCTIONS.md`, audit and nit list `docs/V3_AUDIT.md`. v2 DESIGN.md stays authoritative until sign-off.
  Branch `proposal/hybrid-engine-v3` (off main) holds the v3 docs and the baseline broker build (Adish asked Laksh for the
  audit, nit fixes and the project in a new branch).

## Next steps
0. G0 sign-off on v2 contracts by 6 Dec 11:00 (DESIGN 10.2); Adish confirms official cut-off on the portal.
   Then G1 (6 Dec 22:00, Bronze PASS), G2 (7 Dec 16:00, cut line for G5), G3 (7 Dec 23:30), G4 freeze 8 Dec 11:00, submit by 16:00.
1. Broker server (identity, policy, detection, decision engine, audit log, verify CLI).
2. Bronze PASS, full replay, live mode, own red-team tasks.
3. SOC dashboard + adaptive trust bonus; Dockerfile.
4. Proposal PDF, architecture diagram, security report, video script, Drive folder.

## Open questions
- Who records the video and submits on the portal (leader Adish)? Roles in DESIGN.md 10.1 are proposals.
- Team calls in DESIGN.md v2 11.3 and brief page 7 (internal data to outsiders STEP_UP vs BLOCK, C1-C4 false-block risk,
  holdout author). Previously: Q2-Q8 in v1 11.3 (shared-tool grants, bank-change step-up, public buckets, classifier, dashboard
  access, exact deadline time, ATLAS/OCSF ids to verify).

## Decisions (don't undo)
- v2: provenance is risk evidence, never authority; BLOCK only from hard rules or combinations C1-C4; Adaptive Trust is
  display-only; approvals bound to canonical-args hash; decision and execution status separate; run CLI as
  `uv run python -m sentinel_sandbox.cli` (console script cannot import root-level modules).
- Live techfest.org page + its PDF are authoritative over docs/contest (older 3-round draft): one round due 8 Dec,
  5-7 min video, security report and public MIT repo required.
- Use the team repo above, not a personal one. Fewer larger commits, short messages, Laksh's identity only.

## Session log
- 2026-12-06 (evening): created branch proposal/hybrid-engine-v3; added v3 PDFs, migration note and docs/V3_AUDIT.md (12 findings,
  model facts checked on Hugging Face); fixed .gitignore (`audit/` would have ignored nexus_broker/audit/).
- 2026-12-06: design v2 + AUDIT-RESPONSE.md after Adish's audit; team brief PDF rebuilt for v2; removed dev _dump.py.
- 2026-12-05: added 7-page visual team brief PDF (architecture, lifecycle, provenance, decision engine, coverage, rubric, timeline).
- 2026-12-05: design doc v1 added (docs/DESIGN.md); rubric conflict resolved in favour of the live page.
- 2026-12-05: project set up from Sentinel Sandbox v1.1; baseline measured.

<!-- handoff:auto:start -->
## Auto: repo state

_Refreshed 6 Dec 2026, 8:44 pm IST by `scripts/handoff.mjs` (runs on every commit). Don't edit inside this block._

Branch: `proposal/hybrid-engine-v3` · remote: https://github.com/Masters-Union-IIT-B-Techfest-Contingent/ZeroTrustAi.git

### Last 15 commits

- `8154009` 2026-12-06 20:32 Add v3 audit and fix gitignore
- `0c2dfe2` 2026-12-06 20:32 Add v3 hybrid engine documents
- `559fd3c` 2026-12-06 01:22 Revise design after audit
- `6bb91bb` 2026-12-05 23:08 Add team brief PDF
- `db8ce08` 2026-12-05 22:59 Add design doc
- `17ac5a5` 2026-12-05 22:39 Add Sentinel Sandbox v1.1 base and project setup

### Uncommitted changes at refresh time

```
A  nexus_broker/__init__.py
A  nexus_broker/audit/__init__.py
A  nexus_broker/audit/chain.py
A  nexus_broker/audit/export.py
A  nexus_broker/audit/log.py
A  nexus_broker/audit/verify.py
A  tests/test_nexus_audit.py
?? nexus_broker/__main__.py
?? nexus_broker/cli.py
?? nexus_broker/dlp.py
?? nexus_broker/engine.py
?? nexus_broker/policy.py
?? nexus_broker/policy/
?? tests/test_nexus_engine.py
```
<!-- handoff:auto:end -->
