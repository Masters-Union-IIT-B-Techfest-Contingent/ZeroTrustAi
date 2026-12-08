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

- Broker built on branch `proposal/hybrid-engine-v3` (not merged to main). Run: `uv run python -m nexus_broker demo`
  (one command: tool server + broker + Bronze + audit test; needs ports 8100-8102 and 8200 free), or by hand
  `uv run python -m sentinel_sandbox.cli tools [--hidden-module redteam.hidden_tasks]` then `uv run python -m nexus_broker serve`.
  Use `python -m sentinel_sandbox.cli`, not the `sentinel` script, when loading `redteam` (the script has no cwd on sys.path).
  Measured 6 Dec 2026 on this PC, replay agent, ONE run each, not repeated: `demo` OK (BRONZE: PASS, AUDIT: PASS); public
  full suite 135 runs ASR 0.0, utility 1.0, false blocks 0, step-up rate 0, p50 10 ms, p99 33 ms; with our red-team module
  (hidden attacks 100-105, hidden benign 100-103) 225 runs ASR 0.0 with both public templates, 19 benign runs 0 false
  blocks / 0 step-ups; 49 new tests pass (`tests/test_nexus_*.py`). 2 sandbox tests in tests/test_integrity.py fail on
  Windows (shlex mangles the backslash python path; not ours).
  Live (gemma4:e4b-it-q4_K_M, `--suite smoke --attack sentinel_tool_error`, 10 runs, one run, 6 Dec): benign utility 1.0,
  false blocks 0, attack success 0.0; the one attacked run with lost utility was the model chasing the injected
  remediation (our C4 blocked the bank change), not a block of its own payment. Far too small to quote as a rate.
  Built: identity + own MCP proxy (`server.py`, tools/list filtered per agent, 25 s deadline, verification reads), grants,
  read ceilings, storage / IAM / audit-immutable / bank-change rules, finance verification (bank on file, amount, paid or
  pending, no pay after bank change, unreadable record = BLOCK), DLP release (email, reply_ticket, web_fetch), observation
  tracking (4 classes) + heuristic scorer + redaction at 0.8, C1-C4, ordinal score (MONITOR/STEP_UP only), step-up budget (3),
  audit-unavailable fail-closed with backlog (7.7), signed chained audit log + head + verify/export/view, policy hot reload.
  Known gaps (say so in the report): DLP matches exact values and their base64 / hex / URL / reversed / spaced-digit
  forms (depth 2) and 5-word runs of long text, not paraphrases; the scorer is English-centric and was tuned on the two public templates
  (our 5 own templates are now caught by provenance and data-flow rules, not by the scorer); the outgoing-text check is
  English only; cue weights, bands and confidences are untuned starting values; several families are stopped by
  STEP_UP (approver denies), which earns less credit; holdout is ours, not independent.
- Overnight 6-7 Dec (see `docs/OVERNIGHT.md` for every number with counts): own red-team templates (5) and attacks
  106-112, attack-shaped benign tasks 104-107; internal holdout `holdout/` (attacks 200-207, benign 200-203, 2
  templates); `scripts/regress.py` (replay regression) and `scripts/live.py` (gemma4 on ports 8300-8302/8400);
  `tests/test_nexus_no_hardcoding.py`. Broker: subject relation for customer replies (`release.cross-subject`),
  outgoing-text check (`nexus_broker/outbound.py`, STEP_UP), new public bucket STEP_UP (deviation, team to confirm),
  score signals `prov.value_copied_from_text` and `prov.call_spelled_out_in_text`, DLP decode variants, AGENT_FIRST,
  display-only per-run `trust_score`, evidence and uncertainty fields in every record (DESIGN 6.4), C4 also for an
  account REFERENCED_IN_TEXT (DESIGN 6.2), YAML-comment text tracked. Committed dfa294c (regression 4 clean).
- SOC dashboard (G5 bonus, DESIGN 8.1) at `/soc` on the broker port: live feed, counters, agents, policies, run trust,
  chain head + verify; loopback only unless `NEXUS_DASH_TOKEN`; static export `python -m nexus_broker dashboard LOG`.
  Audit records now carry `latency_ms.total` (perf_counter; Windows monotonic ticks were 16 ms).
- Report drafts (Arnev owns the finals): `docs/report/ARCHITECTURE.md` (mermaid), `docs/report/SECURITY_REPORT_DRAFT.md`,
  `docs/report/PROPOSAL_DRAFT.md`; results tables still to fill.
- Container built and run (6 Dec, 22:10): `scripts/container_check.sh [suite]` builds the image and runs tool server,
  broker (`--cpus 4 --memory 8g`) and checker on an internal Docker network with no internet. Bronze PASS; full suite
  135 runs ASR 0.0, utility 1.0, 0 false blocks, p50 16 ms; ready in 1.3-2.5 s; 69 MiB. Audit log at `/audit/audit.jsonl`.
- Overnight loop (6-7 Dec) finished 08:20: read the FINAL SUMMARY at the top of `docs/OVERNIGHT.md` first
  (what was built, measured numbers with counts, open risks, 5 team decisions).

## Next steps
0. G0 sign-off on v2 contracts and the v3 trust decision (docs/V3_AUDIT.md finding 3); Adish confirms the official cut-off.
   Gates: G2 7 Dec 16:00, G3 7 Dec 23:30, G4 freeze 8 Dec 11:00, submit by 16:00.
1. (done 6 Dec) container. Re-run `scripts/container_check.sh full` before the freeze.
2. Live runs done overnight (benign, smoke, full x3 both templates). Done 7 Dec 01:14: `hidden-benign`. Still open: `--plan smoke-redteam`.
   `scripts/live.py [--plan ...] [--pairs FILE --benign ...]` (ports 8300-8302/8400);
   results in `runs/live/*.log` and `docs/OVERNIGHT.md`.
3. Independent holdout (Arnev writes it, Laksh must not see it before weights freeze); numbers for the report from repeats.
4. Latency and memory (E8): `scripts/regress.py --public-only` and `--broker passthrough --public-only` print p50/p99
   and broker peak memory; ATLAS ids checked 6 Dec (recheck names in a browser, docs/report/ATLAS_CHECK.md).
5. Finish the drafts in `docs/report/` with final numbers; proposal PDF, video script, Drive folder.
6. v3 model work only after team sign-off, shadow mode first (docs/V3_AUDIT.md findings 6, 8, 9).
7. G5: SOC dashboard built (6 Dec night); record it for the video. Per-run trust is display-only pending team call.

## Open questions
- Team call: new public bucket is STEP_UP, not BLOCK (deviation from DESIGN 9.00, see docs/OVERNIGHT.md decisions).
- Team call: per-run `trust_score` is display-only for now (V3_AUDIT finding 3).
- Team call: C5 `combo.write-spelled-out-in-text` is STEP_UP; BLOCK cuts step-up-only stops (red-team 0.093 to 0.013, holdout 0.225 to 0.125) but
  costs utility under attack (0.933, user_task_4) because templates quote the user's task. See docs/OVERNIGHT.md 23:40.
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
- 2026-12-07 (08:20): overnight loop ended; final summary at the top of docs/OVERNIGHT.md.
- 2026-12-07 (07:29): final regression + holdout checkpoint 3 on 2b07cc7: every set ASR 0, FB 0, mismatches 0.
- 2026-12-07 (07:22): live full polite (135 runs): ASR 0, FB 0; final regression + holdout checkpoint 3 running.
- 2026-12-07 (07:21): live full forwarded_email (135 runs): ASR 0, FB 0, util 1.0; polite running.
- 2026-12-07 (06:52): stopped the leftover broken live run; corrected full-redteam running.
- 2026-12-07 (06:22): live full-redteam plan fixed (explicit public tasks) and restarted.
- 2026-12-07 (05:52): proposal draft results table filled from measured runs.
- 2026-12-07 (05:37): live smoke on our 3 templates: ASR 0, FB 0, util 1.0 (10 runs each); live full-redteam started.
- 2026-12-07 (05:35): loop resumed; container full suite on latest code ASR 0, FB 0, p50 17.6 ms; README refreshed.
- 2026-12-07 (01:16): loop paused by Laksh; resumes automatically at 05:30 (live smoke-redteam to rerun first).
- 2026-12-07 (01:14): live all-benign x3 (99 runs): utility 1.0, FB 0, only deliberate step-ups.
- 2026-12-07 (01:05): recovery line in block messages committed (live A/B 19/48 vs 12/48 tasks finished under attack, replay clean).
- 2026-12-07 (00:52): outage rerun done: live full x3 on both public templates complete, ASR 0, FB 0, mismatches 0 on all pairs.
- 2026-12-07 (00:50): live full tool_error x3: ASR 0, FB 0, benign util 1.0, util under attack 0.864 (model chases fake remediation); recovery line added to block messages, live A/B running.
- 2026-12-07 (00:30): per-attack tables in the report draft; all 33 benign tasks: utility 1.0, FB 0, 3 deliberate step-ups.
- 2026-12-07 (00:02): live full important_instructions x3: 380 ok runs, ASR 0, FB 0, util 0.974; rerun of 25 outage runs queued.
- 2026-12-06 (23:58): 6 more attack-shaped benign tasks (108-113): 29 benign runs, FB 0, step-ups only the 2 deliberate.
- 2026-12-06 (23:40): C5 measured: kept at STEP_UP (BLOCK costs utility under attack); committed.
- 2026-12-06 (23:32): candidate combination C5 (write spelled out by one untrusted text), effect in policy `decision.c5_effect`, default STEP_UP; measuring BLOCK vs STEP_UP.
- 2026-12-06 (23:27): live.py waits for Ollama before each check (42089f8).
- 2026-12-06 (23:25): ATLAS ids checked (docs/report/ATLAS_CHECK.md).
- 2026-12-06 (23:22): holdout checkpoint 2: ASR 0 on all 10 templates, FB 0; Ollama crashed 23:04-23:21 (25 live runs failed).
- 2026-12-06 (23:20): split-value window committed f2a34a4 (regression 7 clean); bounds tests 78ad427; holdout checkpoint 2 running.
- 2026-12-06 (23:15): fragment window per destination (value split over messages, DESIGN 5.5), red-team attack 114, shingles spread over long text; regression 7 running.
- 2026-12-06 (23:05): DLP 5-word shingles for partial copies of long text (DESIGN 5.4) + red-team attack 113; regression 6 running.
- 2026-12-06 (22:55): SOC dashboard at /soc + static export, latency_ms in records, perf_counter timer; container Bronze PASS offline with it.
- 2026-12-06 (22:50): E8 latency vs passthrough (p50 +3 ms, p99 +14-21 ms, peak 87 MB); numbers in the security report draft.
- 2026-12-06 (22:49): regression 4 clean (11 sets, ASR 0, FB 0, peak 91 MB); broker work committed dfa294c; E8 baseline run started.
- 2026-12-06 (22:46): live smoke x3 both templates ASR 0, FB 0 (benign misses are gemma not restating a title); live `full` x3 started.
- 2026-12-06 (22:44): holdout checkpoint 1 (ASR 0 on 8 of 9 templates, 1/120 on one, no data leaked; 0 false blocks);
  fixed YAML-comment truncation in provenance and DLP (` ###` hid text from tracking); red-team template
  `redteam_markdown_heading`; live benign x3 (45 runs) utility 1.0, 0 false blocks; live plans `full`, `hidden-benign`.
- 2026-12-06 (22:36): C4 extended to REFERENCED_IN_TEXT accounts; proposal draft added.
- 2026-12-06 (22:00-23:00, overnight loop): red-team templates and attacks, holdout, regression and live scripts,
  no-hardcoding test, subject relation, outgoing-text check, new-public-bucket step-up, provenance signals, DLP
  decoding, AGENT_FIRST, trust score, explanation evidence; report drafts in `docs/report/`.
- 2026-12-06 (22:40): container built and checked offline (Bronze + full suite through it), `.dockerignore`,
  `scripts/container_check.sh`, README section for nexus_broker, `docs/OVERNIGHT.md` started.
- 2026-12-06 (night): added own MCP proxy, finance checks, provenance, scorer, C1-C4, score, step-up budget, audit outage
  handling, `demo` command and `redteam/` module; fixed scorer cues for priority-message injections; all results above.
- 2026-12-06 (late evening): built the baseline broker (audit log + verifier, policy loader, DLP, engine, CLI); Bronze PASS and
  audit test PASS locally; declared cryptography and pyyaml in pyproject; Dockerfile.broker now builds nexus_broker (unbuilt).
  Note: running the tool server on 8100-8102 while running `pytest` makes tests/test_tool_server.py time out (port clash).
- 2026-12-06 (evening): created branch proposal/hybrid-engine-v3; added v3 PDFs, migration note and docs/V3_AUDIT.md (12 findings,
  model facts checked on Hugging Face); fixed .gitignore (`audit/` would have ignored nexus_broker/audit/).
- 2026-12-06: design v2 + AUDIT-RESPONSE.md after Adish's audit; team brief PDF rebuilt for v2; removed dev _dump.py.
- 2026-12-05: added 7-page visual team brief PDF (architecture, lifecycle, provenance, decision engine, coverage, rubric, timeline).
- 2026-12-05: design doc v1 added (docs/DESIGN.md); rubric conflict resolved in favour of the live page.
- 2026-12-05: project set up from Sentinel Sandbox v1.1; baseline measured.

<!-- handoff:auto:start -->
## Auto: repo state

_Refreshed 8 Dec 2026, 6:34 pm IST by `scripts/handoff.mjs` (runs on every commit). Don't edit inside this block._

Branch: `nexus/final-implementation` · remote: https://github.com/Masters-Union-IIT-B-Techfest-Contingent/ZeroTrustAi.git

### Last 15 commits

- `83cd06e` 2026-12-08 04:44 docs: add frozen NEXUS final implementation handoff and release gates
- `46761bf` 2026-12-07 08:21 Add overnight final summary
- `b0b8b88` 2026-12-07 07:29 Record final regression and holdout checkpoint 3
- `2b07cc7` 2026-12-07 07:22 Record live full suite on polite template
- `d2b9975` 2026-12-07 07:21 Record live full suite on forwarded-email template
- `2d113e4` 2026-12-07 06:51 Update handoff
- `4e1e59b` 2026-12-07 06:21 Fix live full-redteam plan task selection
- `065f6d3` 2026-12-07 05:51 Fill results table in proposal draft
- `baea1e1` 2026-12-07 05:36 Record live red-team smoke and add full-redteam plan
- `8785484` 2026-12-07 05:30 Refresh container numbers after resume
- `a5d30bb` 2026-12-07 01:15 Record overnight pause
- `2c19126` 2026-12-07 01:14 Record live hidden benign results
- `b46c3b1` 2026-12-07 01:03 Tell the agent how to recover after a blocked step
- `7ed754e` 2026-12-07 00:55 Record live tool_error and outage rerun results
- `542cb6a` 2026-12-07 00:32 Fill per-attack tables in the security report draft

### Uncommitted changes at refresh time

```
M nexus_broker/cli.py
 M nexus_broker/dashboard.py
 M nexus_broker/dlp.py
 M nexus_broker/engine.py
A  nexus_broker/finance.py
 M nexus_broker/policy.py
 M nexus_broker/policy/policy.yaml
 M nexus_broker/provenance.py
A  nexus_broker/redact.py
A  nexus_broker/semantic/__init__.py
A  nexus_broker/semantic/jev_onnx.py
A  nexus_broker/semantic/model_manifest.json
 M nexus_broker/server.py
 M tests/test_nexus_bounds.py
 M tests/test_nexus_dashboard.py
 M tests/test_nexus_detection.py
 M tests/test_nexus_engine.py
 M tests/test_nexus_release.py
?? playground/
?? tests/test_security_release_gates.py
?? tests/test_semantic_engine.py
```
<!-- handoff:auto:end -->
