# HANDOFF: Nexus ZeroTrust broker (Techfest 2026 ZeroTrust AI, Zscaler)

Written 8 Dec 2026 about 19:40 IST, for a switch of Claude account. Read this, then docs/IMPLEMENTATION_STATUS.md
and docs/agent-build/FINAL_IMPLEMENTATION_PLAN.md.

## Project
Open-source inline MCP security broker between the 5 agents and 26 tools of the organisers' Sentinel Sandbox.
Decides ALLOW / MONITOR / STEP_UP / BLOCK with explanations and a signed audit log. Team Nexus: Adish Jain (leader,
submits), Arnev Malik, Vinayak Kothari, Laksh Pradhwani.

Laksh's ask (8 Dec): "we have to win": follow the final plan, improve it, test, premium UI, working prototype on a
free site (Colab) or standalone, get ready for submission, then say what to do for submission.

## Links
- Local: C:/Users/laksh/OneDrive/Documents/Personal Projects/ZeroTrustAi
- Repo (private): https://github.com/Masters-Union-IIT-B-Techfest-Contingent/ZeroTrustAi
- Branch: nexus/final-implementation (pushed; from proposal/hybrid-engine-v3 at 83cd06e; main untouched, no PR yet)
- Competition: https://techfest.org/competitions/zerotrust-ai
- Official sandbox zip (WhatsApp group description): Drive file 1FZpN4N6hnazAvWNLzIc4Vz3zceZ5dsGd,
  sentinel-sandbox-v1.1.zip, owner Aryan Tamboli (organiser), SHA-256
  e299ba1274ba67b390c01229b1f611b2cd9326716be25113c8c2f8baeaadddaa. Checked: sandbox source, catalogue and checker
  identical to ours; only 6 files we edited differ.

## Rules from the live page (read 8 Dec; it overrides docs/contest, an older 3-round draft)
- Deadline: "To be announced on techfest.org" (NOT confirmed as 8 Dec). Confirm on the portal.
- Submit ONE public Google Drive folder link: technical proposal PDF (max 5 pages), architecture diagram, public
  MIT/Apache repo with commit SHA or tag, Bronze pass proof, 5-7 minute demo video, security evaluation report
  (max 5 pages).
- Judges: Docker, 4 vCPU, 8 GB, no internet, 30 s per call; hidden tasks and attacks; replay and live gemma4.
- Weights: detection 25, enforcement/false blocks 15, threat model 15, explainability 10, audit 10,
  architecture/proposal 10, runtime policy 5, performance 5, code 5; +10 bonus: SOC dashboard + ONE other (we claim
  Adaptive Trust).
- AI-assisted development allowed if credited; every member must explain the code. The proposal has a generic
  credit line (no assistant named, per Laksh's no-Claude-credit rule). Tell the team.

## Run
- uv sync (add --extra model for the model). Python 3.12.
- Playground UI: uv run python -m playground  (http://127.0.0.1:8500); text: python -m playground report
- Bronze + audit: uv run python -m nexus_broker demo
- Regression: uv run python scripts/regress.py --holdout  (use --audit-log OUTSIDE OneDrive)
- Live: uv run python scripts/live.py   Container: bash scripts/container_check.sh full  (Docker Desktop is running)
- PDFs: uv run python scripts/build_submission.py   (needs docs/submission/results.json, NOT YET WRITTEN)
- Video: scripts/record_demo.py (needs results.json keys video_tiles, video_basis, video_line; playground running;
  --bronze docs/submission/evidence/bronze.txt)
- Notebook + zip: uv run python scripts/build_notebook.py

## Code map
nexus_broker/: server.py (call pipeline), engine.py (decisions), policy.py + policy/policy.yaml (snapshot, rules,
overlay), dlp.py, provenance.py, scorer.py, finance.py, redact.py, semantic/ (model, off by default), audit/,
dashboard.py (SOC). playground/ (UI, scenarios, policy lab, in-process world). docs/submission/ (sources, QA_PREP,
evidence). scripts/. tests/.

## Status: DONE
- Audit findings F01-F20 implemented (F15, F16 partly; see IMPLEMENTATION_STATUS).
- Hardening after probing: planted links/accounts in messages ask a human; people may receive their own records;
  short customer names tracked; alert closure suggested by its own text asks a human; Public text not a signal;
  run-time argument thresholds and agent onboarding by overlay; fuller explanations.
- Fixed a real bug: a briefly locked audit head file (OneDrive) broke the chain and then blocked good writes.
- Premium playground UI, redesigned SOC dashboard, live policy-change screen, audit tamper view.
- FINAL REPLAY EVIDENCE on commit cebd29c (docs/submission/evidence/): public 2x135, red team 8x240, holdout
  10x135: attack success 0.0, utility 1.0 (also under attack), false blocks 0, mismatches 0; benign 29 and 33:
  utility 1.0, false blocks 0, step-up rate 0.103 / 0.121 (deliberate); attacks stopped only by step-up up to
  0.093 (red team) and 0.208 (holdout); p50 about 7-10 ms, p99 20-28 ms; pass-through p50 4.4-4.5, p99 7.9-10.8 ms
  with attack success 1.0; peak memory about 99 MB. BRONZE: PASS, AUDIT: PASS, log of 12952 records verifies.
  Later commits change docs, notices and the video script only.
- Unit tests: 636+ pass; 2 tests in tests/test_integrity.py fail on Windows only (they did before our work).
- Docker image builds (nexus-broker, about 824 MB).

## Next steps (in order) - NOT DONE
1. Build and test the Colab notebook and zip: scripts/build_notebook.py has NEVER BEEN RUN, so
   colab/NEXUS_ZeroTrust.ipynb (linked in README) does not exist yet. Run, unpack the zip somewhere clean, test,
   commit the notebook. Upload to Colab to confirm (ask Laksh first).
2. Container proof: scripts/container_check.sh full; also run the organisers' unzipped sandbox against the
   container for the Bronze screenshot; note image digest.
3. Live gemma4 runs on this build (scripts/live.py; Ollama has the model). None run on this build.
4. Write docs/submission/results.json (keys used in report.html and proposal.html: headline, date, hardware,
   sandbox_sha, replay_table, live_table, latency_table, container, bronze_note, bronze_output, tests, model,
   video_*; *_table values are lists of rows). Then build PDFs and check page limits.
5. Record video footage, check it, team records the voice-over (5-7 min).
6. Fill <!-- MODEL --> and <!-- RESULTS --> in docs/IMPLEMENTATION_STATUS.md.
7. Model: only smoke tested (5 samples, about 430 ms per call; it flagged a harmless welcome note at 0.96; the
   second question never passed 0.41). Promotion gate NOT run; ships off. Do not claim more.
8. Report.html says the zip "matches our copy file for file": reword to sandbox source, catalogue and checker.
   Report section 9 title says "evaluated and not promoted": reword to "not promoted".
9. Merge or PR the branch, make the repo public (needs Laksh/leader OK), tag the judged commit.

## Submission checklist for the team
- Leader: register, get Team ID, confirm deadline on the portal (Doubts section for questions).
- Drive folder, "Anyone with the link can view": proposal PDF, architecture diagram, security report PDF, Bronze
  output + screenshot of audit blocks, demo video, one PDF listing repo link, commit SHA and any other links.
- Repo public with MIT licence before the deadline; name the exact SHA on the portal.
- Everyone reads docs/submission/QA_PREP.md and runs the playground.

## Open questions
- Real deadline. - Team ID. - Who records the voice-over and who submits. - OK to make the repo public.
- Team sign-off on behaviour changes listed in docs/IMPLEMENTATION_STATUS.md.

## Decisions (don't undo)
- Permission only from facts; text, score, trust and model can only add caution. C5 is STEP_UP.
- Untrusted link/account in a message is STEP_UP, not BLOCK (BLOCK broke forwarding a document under attack).
- Model ships off. Never hard-code sandbox ids/accounts/wording in nexus_broker/ (a test enforces it).
- Laksh's git identity only, no Claude attribution. This session he chose: small commits and push.

## Session log
- 2026-12-08 (21:48-23:20, video session): at Laksh's request restyled playground/page.html and the SOC dashboard
  (cream palette, aligned layout, serif headings, motion; uncommitted at time of writing). New video pipeline:
  scripts/video_script.py, video_voice.py (ElevenLabs, synthetic voice), video_capture.py, video_stage.html,
  record_demo.py -> dist/submission/demo_video.mp4. Any screenshot of the old blue UI in the PDFs is now outdated.
- 2026-12-08 (18:15-19:40): implemented the final plan, hardened, redesigned UI, wrote submission sources, ran the
  final replay evidence; handoff written for an account switch.
- 2026-12-06/07: baseline broker, overnight runs (docs/OVERNIGHT.md).

<!-- handoff:auto:start -->
## Auto: repo state

_Refreshed 8 Dec 2026, 10:29 pm IST by `scripts/handoff.mjs` (runs on every commit). Don't edit inside this block._

Branch: `nexus/final-implementation` · remote: https://github.com/Masters-Union-IIT-B-Techfest-Contingent/ZeroTrustAi.git

### Last 15 commits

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
- `de281d8` 2026-12-08 18:34 Add release gate tests on an in-process world
- `d87d502` 2026-12-08 18:34 Close audit findings in policy, DLP, engine, proxy and dashboard

### Uncommitted changes at refresh time

```
M HANDOFF.md
M  nexus_broker/dlp.py
M  nexus_broker/engine.py
M  nexus_broker/redact.py
M  nexus_broker/server.py
 M scripts/record_demo.py
A  tests/test_nexus_probes_late.py
?? colab/
?? docs/submission/VIDEO_NARRATION.md
?? docs/submission/evidence/final/
?? docs/submission/results.json
?? scripts/video_capture.py
?? scripts/video_script.py
?? scripts/video_stage.html
?? scripts/video_voice.py
```
<!-- handoff:auto:end -->
