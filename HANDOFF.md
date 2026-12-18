# HANDOFF: Nexus ZeroTrust broker (Techfest 2026 ZeroTrust AI, Zscaler)

## Project
Open-source inline MCP security broker between the 5 agents and 26 tools of the organisers' Sentinel Sandbox. It
decides ALLOW / MONITOR / STEP_UP / BLOCK with explanations and a signed audit log. Team Nexus: Adish Jain (lead),
Arnev Malik, Vinayak Kothari, Laksh Pradhwani.

## Links
- Repo: https://github.com/Masters-Union-IIT-B-Techfest-Contingent/ZeroTrustAi (single branch: main)
- Competition: https://techfest.org/competitions/zerotrust-ai
- Hosted live demo (finale): https://nexus-live-demo-three.vercel.app (guide at /guide, docs/LIVE_DEMO_GUIDE.md)
- Further reading: docs/IMPLEMENTATION_STATUS.md, docs/submission/

## Run
- uv sync (add --extra model for the optional model). Python 3.12.
- Playground: uv run python -m playground  (http://127.0.0.1:8500); text: python -m playground report
- Bronze and audit: uv run python -m nexus_broker demo
- Regression: uv run python scripts/regress.py --holdout   Live model: uv run python scripts/live.py
- Offline container: bash scripts/container_check.sh full
- Round 3: replay of hidden-text styles: uv run python scripts/regress_r3.py (ports 8100-8102, 8200 free);
  Day 1 drill: python scripts/drill.py; policy at run time: python -m nexus_broker adapt --help (docs/RUNBOOK.md);
  load: python scripts/load_test.py; log questions: python -m nexus_broker audit ask <log> "why was X blocked?";
  witness check: python -m nexus_broker audit verify <log> --witness <stdout.log>
- PDFs: uv run python scripts/build_submission.py --team-id <id>   Bronze proof: scripts/final_evidence.py
- Video: playground running, then scripts/video_capture.py and scripts/record_demo.py (ElevenLabs key from
  ELEVENLABS_API_KEY or ELEVENLABS_KEY_FILE)
- Notebook and zip: uv run python scripts/build_notebook.py

## Code map
nexus_broker/: server.py (call pipeline), engine.py (decisions), policy.py and policy/policy.yaml, dlp.py,
provenance.py, scorer.py, finance.py, redact.py, semantic/ (model, off by default), audit/, dashboard.py (SOC).
Round 3 adds: canonicalize.py (views of untrusted text), dictation.py (C6), ssrf.py, state.py, adapt.py (run-time policy CLI),
taxonomy.py (OWASP/ATLAS), assistant.py (audit ask), compat.py (runs without the sandbox kit); scripts/drill.py,
scripts/load_test.py, scripts/regress_r3.py, redteam/obfuscated.py; docs/ROUND3.md, docs/RUNBOOK.md.
playground/ (UI). docs/submission/ (document sources, results.json, evidence). scripts/, tests/.

## Status (15-16 Dec 2026, Round 3 finale upgrade)
- Repo: private TheRealLaksh/ZeroTrustAi-Nexus-v3 (this folder). The old ZeroTrustAi repo stays the Round 1 submission only. Built from the team
  plan (Adish's master plan, 876 lines). Read docs/ROUND3.md first: what changed, numbers, what was left out.
- Done: Spec A/B detection (canonicalize, hidden-text views, C6 dictation, SSRF, URL inventory, entity bundles, bulk
  directory, stored-injection guard, multilingual cues, YAML bomb guard); Spec C (adapt CLI, shadow rules, downgrade
  alerts, drill, runbook); Spec D (witness, verify --witness, OCSF/ECS, taxonomy gate, terminal escaping); Spec E
  (off-loop audit writer, /healthz, call_id and stage latency, compat shim, multi-stage image, entrypoint, load test);
  Spec F (audit ask, POST /soc/ask, governance feed).
- Measured on this PC: replay of 11 hidden-text styles (360 runs each): 0 attacks landed (Round 1 code: 8.4% on five
  styles, 3.8% defanged). Benign: same 4 step-ups as before, 0 false blocks. Public, red-team and holdout: 0 landed.
  Unit tests: 982 pass in the full run; known failures only: 2 in tests/test_integrity.py (Windows, path with spaces)
  and two timing/memory tests in tests/test_nexus_bounds.py that fail when the machine is loaded.
- Step-ups to blocks (16 Dec, branch `step-ups-to-blocks`, not merged): four cases the approver always refused are now
  BLOCK (C7 and replies asking for a secret). Refused approvals 273 to 121, granted 665 unchanged, 0 landed, 0 false
  blocks. Off switch: overlay `settings.decision.dictated_effect: STEP_UP`. Details: docs/ROUND3.md section 1.
- Submission PDFs rebuilt from the 16 Dec numbers: `scripts/build_submission.py --team-id <id>` (dist/submission/, not
  in git). The live gemma4 table in the report is still the 8 Dec Round 1 measurement and says so.
- Not verified: the 17-suite six-broker benchmark of the plan (it lives on Vinayak's Mac), live gemma4 on Ollama,
  the 94% credit target itself, a Linux Docker host with a real root:root bind mount (Windows bind mount and tmpfs
  were tested), the container check on the very last commit (see session log).
- Utility under attack on the hidden-text styles is about 0.80 in our replay (1.0 benign): the replay's injected text
  repeats the user's task, so legitimate calls that match that echo are blocked. Accepted for full-credit blocks.

## Next steps
0. Review and merge `step-ups-to-blocks`. Decide which repository URL the PDFs print (default: this private repo;
   `--repo <url>` changes it); judges cannot open a private one.
1. Team reads docs/ROUND3.md and docs/RUNBOOK.md; each member picks a vertical (plan section 8.2) and can explain it.
2. Review the branch (git log round3-nexus-v3), then decide how to ship: merge to main and tag before the 18 Dec freeze.
3. Re-run on the Docker host: bash scripts/container_check.sh bronze, then full; live gemma4 (scripts/live.py).
4. Rehearse the Day 1 drill: python scripts/drill.py, and the runbook commands with --dry-run.
5. Update the demo copy used on stage (C:\dev\zerotrust-final-demo is still the Round 1 tag) and the deck.

## Decisions (don't undo)
- Permission only from facts; text, score, trust and model can only add caution.
- An untrusted link or account in a message is STEP_UP, not BLOCK.
- The model ships off. No sandbox ids, accounts or attack wording in nexus_broker/ (a test enforces it).
- UI and video palette: cream paper, ink, forest, terracotta, ochre, denim; serif headings.
- Round 3: audit key stays token-derived (optional NEXUS_AUDIT_KEY_FILE); missing .head is not fatal; the stdout
  witness covers rollback. Entrypoint drops to uid 10001 only when it can write /audit. Assistant is built.
- Hidden text (tags, selectors, bidi, look-alikes, off-screen CSS, ROT13) is evidence: a destination or value that only
  such text carries is blocked. Plain base64, URL and HTML encoding is not hidden text.
- Cut on purpose (plan section 7): ML classifiers, Model2Vec, broad output spotlighting, hard call budgets, cross-run
  trust, kill switch, A2A, Cedar/OPA, eBPF.

## Session log
- 2026-12-18: hosted live demo on Vercel (branch live-demo-hosted, not merged): https://nexus-live-demo-three.vercel.app (project nexus-live-demo, region bom1). Entry api/index.py runs the real playground with /tmp paths, model off; docs/LIVE_DEMO_GUIDE.md (also at /guide) is the stage script; scripts/check_live_demo.py <url> checks it end to end. Redeploy: vercel deploy --prod --yes from the worktree.
- 2026-12-16: audited the final regression, turned 152 always-refused step-ups into blocks, re-ran the regression (3,602
  runs), hidden-text replay (3,960 runs), container check and drill, and updated the proposal, report, README and PDFs.
- 2026-12-16: after Adish's review of the v3.1 plan: approvals bind to a policy generation counter (A-B-A replay);
  benign twins for every hidden-text style added (tests/test_nexus_round3_followups.py). Decided: overlay may lower
  a classification (signed catalogue_downgrade alert), as in the master plan.
- 2026-12-15/16: Round 3 upgrade built overnight from the team plan: detection core, then four parallel workstreams
  merged (policy adapt, audit/witness, container/concurrency, assistant). Replay and benign checked.
- 2026-12-08: implemented the final plan, hardened, redesigned the UI, measured, built documents and video.
- 2026-12-06/07: baseline broker and overnight runs.

<!-- handoff:auto:start -->
## Auto: repo state

_Refreshed 16 Dec 2026, 12:44 am IST by `scripts/handoff.mjs` (runs on every commit). Don't edit inside this block._

Branch: `round3-nexus-v3` Â· remote: https://github.com/Masters-Union-IIT-B-Techfest-Contingent/ZeroTrustAi.git

### Last 15 commits

- `d14d5da` 2026-12-15 23:49 Bound cue cost on huge text and skip a duplicate raw scan
- `44fd716` 2026-12-15 23:32 Round 3 docs and handoff; stego value rule ignores bare words
- `8059496` 2026-12-15 22:38 Merge fixes: stego needs a text-only value, lint, escapes for invisible characters, css template
- `6d3c114` 2026-12-15 22:07 Merge branch 'r3-e' into round3-nexus-v3
- `9393bab` 2026-12-15 22:06 Spec E: ordered off-loop audit writer, call telemetry, /healthz, compat fallback, slim privilege-dropping image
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

### Uncommitted changes at refresh time

```
M  HANDOFF.md
M  docs/ROUND3.md
M  nexus_broker/policy.py
M  nexus_broker/server.py
A  tests/test_nexus_round3_followups.py
```
<!-- handoff:auto:end -->

