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

- SUBMITTED on the Techfest portal 8 Dec 2026 (Drive folder link). The judged commit is tag round1-submission;
  do not move it unless the Drive PDFs that name it are replaced too, and never after the deadline.
- 8 Dec, late: removed internal planning docs and other branches; redesigned the README (artwork in docs/assets/,
  sandbox guide moved to docs/sandbox-kit.md). The tag then moved to the new-README commit and the Drive PDFs were replaced (about 23:40);
  anything on main after the tag is documentation only (handoff, and the restyled PDF and diagram sources;
  the Drive PDFs use that style and still name the tagged commit).
- Colab notebook: its cells passed on clean Linux with Python 3.12 (not yet run on Colab itself).

## Next steps
- Every member runs the playground and can explain the code (technical Q&A; the preparation sheet is kept outside
  the repo).
- Team sign-off on the behaviour changes in docs/IMPLEMENTATION_STATUS.md.
- Optional: run colab/NEXUS_ZeroTrust.ipynb once on Colab.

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

_Refreshed 15 Dec 2026, 10:07 pm IST by `scripts/handoff.mjs` (runs on every commit). Don't edit inside this block._

Branch: `round3-nexus-v3` · remote: https://github.com/Masters-Union-IIT-B-Techfest-Contingent/ZeroTrustAi.git

### Last 15 commits

- `039624c` 2026-12-15 21:49 Merge branch 'r3-c' into round3-nexus-v3
- `100328f` 2026-12-15 21:48 Runtime policy adaptation: overlay merge, adapt CLI, shadow rules, downgrade alerts, drill and runbook
- `9bae366` 2026-12-15 21:48 Merge branch 'r3-f' into round3-nexus-v3
- `5801420` 2026-12-15 21:47 Add the deterministic forensic assistant: audit ask, POST /soc/ask, Ask box and governance feed
- `ea4b326` 2026-12-15 21:44 Merge branch 'r3-d' into round3-nexus-v3
- `4970be4` 2026-12-15 21:44 Faster inspect (libyaml, cached scores), bundle strength rule, obfuscation replay templates
- `e223135` 2026-12-15 21:43 Add stdout witness, OCSF export, taxonomy tags and terminal-safe audit output
- `91549b0` 2026-12-15 21:29 Read every view of untrusted text: shared canonicalizer, owner dictation, SSRF guard, URL inventory, entity bundles, bulk-directory and stored-injection rules
- `76ae71e` 2026-12-08 23:44 Restyle the submission documents and diagram in the product palette
- `8b6e12b` 2026-12-08 23:40 Note the final submitted commit in the handoff
- `a624480` 2026-12-08 23:37 Update the handoff for the new README
- `d6874f9` 2026-12-08 23:37 Redesign the README around the broker, with demo, results and quick start
- `1bba8d0` 2026-12-08 23:37 Move the organisers' sandbox guide to its own page
- `8c6591a` 2026-12-08 23:37 Add README artwork: animated header, screenshots and a demo clip
- `860769b` 2026-12-08 23:22 Remove internal planning documents and point references at what remains

### Uncommitted changes at refresh time

```
M  .dockerignore
M  Dockerfile.broker
M  nexus_broker/cli.py
A  nexus_broker/compat.py
M  nexus_broker/engine.py
M  nexus_broker/policy.py
M  nexus_broker/server.py
M  pyproject.toml
M  scripts/container_check.sh
A  scripts/entrypoint.sh
A  scripts/load_test.py
A  tests/test_nexus_server_concurrency.py
M  uv.lock
```
<!-- handoff:auto:end -->
