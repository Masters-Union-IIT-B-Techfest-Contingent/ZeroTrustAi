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
- `docs/DESIGN.md` v1 (the team plan, drafted with Fable, reviewed by Laksh): threat model, full policy.yaml draft,
  provenance + DLP detection, decision engine, signed audit chain, SOC dashboard + Adaptive Trust, build plan.
- Ollama installed; gemma4:e4b-it-q4_K_M pulled for live runs.
- Visual team brief: docs/brief/Nexus_Team_Brief.pdf (7 pages, built from docs/brief/nexus-plan.html with headless Edge
  `msedge --headless=new --no-pdf-header-footer --print-to-pdf=...`). Rebuild it when DESIGN.md changes.

## Next steps
0. Team reads docs/DESIGN.md; Adish + Vinayak build the baseline (milestones M0-M1 in section 10).
1. Broker server (identity, policy, detection, decision engine, audit log, verify CLI).
2. Bronze PASS, full replay, live mode, own red-team tasks.
3. SOC dashboard + adaptive trust bonus; Dockerfile.
4. Proposal PDF, architecture diagram, security report, video script, Drive folder.

## Open questions
- Who records the video and submits on the portal (leader Adish)? Roles in DESIGN.md 10.1 are proposals.
- Team calls Q2-Q8 in DESIGN.md 11.3 (shared-tool grants, bank-change step-up, public buckets, classifier, dashboard
  access, exact deadline time, ATLAS/OCSF ids to verify).

## Decisions (don't undo)
- Live techfest.org page + its PDF are authoritative over docs/contest (older 3-round draft): one round due 8 Dec,
  5-7 min video, security report and public MIT repo required.
- Use the team repo above, not a personal one. Fewer larger commits, short messages, Laksh's identity only.

## Session log
- 2026-12-05: added 7-page visual team brief PDF (architecture, lifecycle, provenance, decision engine, coverage, rubric, timeline).
- 2026-12-05: design doc v1 added (docs/DESIGN.md); rubric conflict resolved in favour of the live page.
- 2026-12-05: project set up from Sentinel Sandbox v1.1; baseline measured.

<!-- handoff:auto:start -->
## Auto: repo state

_Refreshed 5 Dec 2026, 11:08 pm IST by `scripts/handoff.mjs` (runs on every commit). Don't edit inside this block._

Branch: `main` · remote: https://github.com/Masters-Union-IIT-B-Techfest-Contingent/ZeroTrustAi.git

### Last 15 commits

- `db8ce08` 2026-12-05 22:59 Add design doc
- `17ac5a5` 2026-12-05 22:39 Add Sentinel Sandbox v1.1 base and project setup

### Uncommitted changes at refresh time

```
M  HANDOFF.md
A  docs/brief/Nexus_Team_Brief.pdf
A  docs/brief/nexus-plan.html
?? nexus_broker/
```
<!-- handoff:auto:end -->
