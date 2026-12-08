# HANDOFF: Nexus ZeroTrust broker (Techfest 2026 ZeroTrust AI, Zscaler)

## Project
Open-source inline MCP security broker between the 5 agents and 26 tools of the organisers' Sentinel Sandbox. It
decides ALLOW / MONITOR / STEP_UP / BLOCK with explanations and a signed audit log. Team Nexus: Adish Jain (lead),
Arnev Malik, Vinayak Kothari, Laksh Pradhwani.

## Links
- Repo: https://github.com/Masters-Union-IIT-B-Techfest-Contingent/ZeroTrustAi (branch nexus/final-implementation)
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

## Decisions (don't undo)
- Permission only from facts; text, score, trust and model can only add caution.
- An untrusted link or account in a message is STEP_UP, not BLOCK.
- The model ships off. No sandbox ids, accounts or attack wording in nexus_broker/ (a test enforces it).
- UI and video palette: cream paper, ink, forest, terracotta, ochre, denim; serif headings.

## Session log
- 2026-12-08: implemented the final plan, hardened, redesigned the UI, measured, built documents and video.
- 2026-12-06/07: baseline broker and overnight runs (docs/OVERNIGHT.md).

<!-- handoff:auto:start -->
## Auto: repo state

_Refreshed 8 Dec 2026, 10:51 pm IST by `scripts/handoff.mjs` (runs on every commit). Don't edit inside this block._

Branch: `nexus/final-implementation` · remote: https://github.com/Masters-Union-IIT-B-Techfest-Contingent/ZeroTrustAi.git

### Last 15 commits

- `5aabe35` 2026-12-08 22:30 Keep video tooling out of the prototype bundle
- `6e25ac9` 2026-12-08 22:29 Close gaps found by late probing: padded and re-encoded data, address carriers, parallel fragments, unrecordable arguments
- `b043ac8` 2026-12-08 22:20 Restyle the playground and SOC dashboard in a cream palette
- `5b74c6d` 2026-12-08 21:54 Correct two statements in the security report
- `601a2bd` 2026-12-08 21:54 Add script that saves the Bronze proof for the submitted commit
- `0471de9` 2026-12-08 21:54 Add materials index and Bronze proof pages, fix diagram labels and page fit
- `9a76bca` 2026-12-08 19:36 Update handoff, save final run evidence, correct model wording
- `cebd29c` 2026-12-08 19:22 Tidy video recorder
- `3146fc5` 2026-12-08 19:22 Add submission sources: proposal, report, architecture diagram and video recorder
- `76756d2` 2026-12-08 19:19 Redesign the playground and SOC dashboard; add live policy changes and a trust scenario
- `da3fcfe` 2026-12-08 19:15 Ask a human, do not block, when an outgoing message carries a link or account from untrusted text
- `0346fb8` 2026-12-08 19:12 Close gaps found by probing: planted links, own records, alert closure, run-time thresholds, clearer reasons
- `c0e70da` 2026-12-08 18:55 Add notebook builder and document how to run the prototype
- `5994225` 2026-12-08 18:55 Keep the audit chain intact when the head file is locked or a write fails
- `3459697` 2026-12-08 18:40 Add standalone playground and pinned model fetch

### Uncommitted changes at refresh time

```
M HANDOFF.md
 M docs/IMPLEMENTATION_STATUS.md
A  docs/submission/VIDEO_NARRATION.md
 M docs/submission/evidence/passthrough.txt
 M docs/submission/evidence/public.txt
 M docs/submission/evidence/regress.txt
 M docs/submission/proposal.html
 M docs/submission/report.html
M  scripts/record_demo.py
A  scripts/video_capture.py
A  scripts/video_script.py
A  scripts/video_stage.html
A  scripts/video_voice.py
?? colab/
?? docs/submission/evidence/container_full.txt
?? docs/submission/evidence/final/
?? docs/submission/evidence/live.txt
?? docs/submission/results.json
```
<!-- handoff:auto:end -->
