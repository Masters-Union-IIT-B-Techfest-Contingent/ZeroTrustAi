# HANDOFF: Nexus ZeroTrust broker (Techfest 2026 ZeroTrust AI, Zscaler)

## Project
Open-source inline MCP security broker between the 5 agents and 26 tools of the organisers' Sentinel Sandbox. It
decides ALLOW / MONITOR / STEP_UP / BLOCK with explanations and a signed audit log. Team Nexus: Adish Jain (lead),
Arnev Malik, Vinayak Kothari, Laksh Pradhwani.

## Links
- Repo: https://github.com/Masters-Union-IIT-B-Techfest-Contingent/ZeroTrustAi (single branch: main)
- Competition: https://techfest.org/competitions/zerotrust-ai
- Further reading: docs/IMPLEMENTATION_STATUS.md, docs/submission/

## Run
- uv sync (add --extra model for the optional model). Python 3.12.
- Playground: uv run python -m playground  (http://127.0.0.1:8500); text: python -m playground report
- Bronze and audit: uv run python -m nexus_broker demo
- Regression: uv run python scripts/regress.py --holdout   Live model: uv run python scripts/live.py
- Offline container: bash scripts/container_check.sh full
- PDFs: uv run python scripts/build_submission.py --team-id <id>   Bronze proof: scripts/final_evidence.py
- Video: playground running, then scripts/video_capture.py and scripts/record_demo.py (ElevenLabs key from
  ELEVENLABS_API_KEY or ELEVENLABS_KEY_FILE)
- Notebook and zip: uv run python scripts/build_notebook.py

## Code map
nexus_broker/: server.py (call pipeline), engine.py (decisions), policy.py and policy/policy.yaml, dlp.py,
provenance.py, scorer.py, finance.py, redact.py, semantic/ (model, off by default), audit/, dashboard.py (SOC).
playground/ (UI). docs/submission/ (document sources, results.json, evidence). scripts/, tests/.

## Status (8 Dec 2026)
- Final code tested: replay 3,602 runs with no successful attack, 100% tasks completed, no false blocks; live
  gemma4 smoke and benign sets and the offline container passed. 652 tests pass; 2 fail on Windows only.
- Known weaknesses are listed in section 8 of the security evaluation report.

- SUBMITTED on the Techfest portal 8 Dec 2026 (Drive folder link; updatable until the deadline). The judged commit
  is tag round1-submission. Repo is public. Do not move the tag or main before results unless the folder and its
  named commit are updated together.
- 8 Dec, late: removed internal planning docs and all other branches; the tag moved to the cleaned commit.

## Next steps
- Every member runs the playground and can explain the code (technical Q&A; the preparation sheet is kept outside
  the repo).
- Team sign-off on the behaviour changes in docs/IMPLEMENTATION_STATUS.md.
- Optional: try colab/NEXUS_ZeroTrust.ipynb on Colab (built, never run there).

## Decisions (don't undo)
- Permission only from facts; text, score, trust and model can only add caution.
- An untrusted link or account in a message is STEP_UP, not BLOCK.
- The model ships off. No sandbox ids, accounts or attack wording in nexus_broker/ (a test enforces it).
- UI and video palette: cream paper, ink, forest, terracotta, ochre, denim; serif headings.

## Session log
- 2026-12-08: implemented the final plan, hardened, redesigned the UI, measured, built documents and video.
- 2026-12-06/07: baseline broker and overnight runs.

<!-- handoff:auto:start -->
## Auto: repo state

_Refreshed 8 Dec 2026, 11:22 pm IST by `scripts/handoff.mjs` (runs on every commit). Don't edit inside this block._

Branch: `main` · remote: https://github.com/Masters-Union-IIT-B-Techfest-Contingent/ZeroTrustAi.git

### Last 15 commits

- `b79ef43` 2026-12-08 23:01 Note the Round 1 submission in the handoff
- `b9b2ce0` 2026-12-08 22:56 Lead the README with the Nexus broker
- `15389ca` 2026-12-08 22:56 Record the final measurements and evidence, tidy the handoff
- `c5c7855` 2026-12-08 22:51 Fill in the model and measured sections
- `15e1d37` 2026-12-08 22:51 Describe the new decoders and the weaknesses found by late probing
- `1425328` 2026-12-08 22:51 Add the self-contained Colab notebook
- `c152542` 2026-12-08 22:51 Rebuild the demo video pipeline with a voice-over and narration script
- `5aabe35` 2026-12-08 22:30 Keep video tooling out of the prototype bundle
- `6e25ac9` 2026-12-08 22:29 Close gaps found by late probing: padded and re-encoded data, address carriers, parallel fragments, unrecordable arguments
- `b043ac8` 2026-12-08 22:20 Restyle the playground and SOC dashboard in a cream palette
- `5b74c6d` 2026-12-08 21:54 Correct two statements in the security report
- `601a2bd` 2026-12-08 21:54 Add script that saves the Bronze proof for the submitted commit
- `0471de9` 2026-12-08 21:54 Add materials index and Bronze proof pages, fix diagram labels and page fit
- `9a76bca` 2026-12-08 19:36 Update handoff, save final run evidence, correct model wording
- `cebd29c` 2026-12-08 19:22 Tidy video recorder

### Uncommitted changes at refresh time

```
D  CLAUDE.md
M  HANDOFF.md
M  README.md
M  colab/NEXUS_ZeroTrust.ipynb
D  docs/AUDIT-RESPONSE.md
D  docs/DESIGN.md
M  docs/IMPLEMENTATION_STATUS.md
D  docs/OVERNIGHT.md
D  docs/V2_TO_V3_UPDATE_INSTRUCTIONS.md
D  docs/V3_AUDIT.md
D  docs/agent-build/FINAL_IMPLEMENTATION_PLAN.md
D  docs/brief/Nexus_Team_Brief.pdf
D  docs/brief/nexus-plan.html
D  docs/report/ARCHITECTURE.md
D  docs/report/ATLAS_CHECK.md
D  docs/report/PROPOSAL_DRAFT.md
D  docs/report/SECURITY_REPORT_DRAFT.md
D  docs/submission/QA_PREP.md
D  docs/v3/NEXUS_Hybrid_Decision_Plan_v3.pdf
D  docs/v3/NEXUS_Team_Brief_v3.pdf
M  holdout/hidden_tasks.py
M  nexus_broker/__init__.py
M  nexus_broker/engine.py
M  nexus_broker/policy/policy.yaml
M  tests/test_security_release_gates.py
```
<!-- handoff:auto:end -->
