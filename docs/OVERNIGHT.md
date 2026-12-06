# Overnight build log, 6 to 7 Dec 2026

Unattended build loop on branch `proposal/hybrid-engine-v3` (every 30 minutes, Laksh asleep, full permission).
A final summary goes at the top after 08:00 IST on 7 Dec.

## Plan (priority order)

1. Container: build `Dockerfile.broker`, run with `--cpus 4 --memory 8g`, contract env vars, catalogue at `/catalog`,
   `/audit` volume; start within 120 s; Bronze through it; README.
2. Generalisation: our own attack templates (forwarded email, JSON system note, polite with no imperatives,
   multilingual, obfuscated or split), more hidden attacks per family (exfil via ticket reply and web_fetch URL,
   public bucket, IAM variants, HR record to attacker value, bank change wording, alert self-close), attack-shaped
   benign tasks (external partner email with no sensitive data, user-requested bank change, legit public website
   bucket). Fix with generic mechanisms only.
3. Gaps: DLP encodings (base64, hex, URL, spaced digits; decode depth 2), outgoing-text check for credential
   solicitation or disabling security (STEP_UP, not BLOCK), AGENT_FIRST observation class, per-run `trust_score`
   (display-only, never changes decisions until the team decides, V3_AUDIT finding 3).
4. Live gemma4 runs in the background: benign suite, attacked smoke on both templates, 3 repeats.
5. E8: latency p50/p99 against the passthrough baseline on the same suite; peak broker memory.
6. Explanation quality: evidence, policy id, remediation in every reason; `audit view --explain`; ECS export.
7. Submission drafts: `docs/report/SECURITY_REPORT_DRAFT.md`, `docs/report/PROPOSAL_DRAFT.md` (at most 5 pages),
   mermaid architecture diagram, README section.
8. Only if all of the above is solid: SOC dashboard (G5).

## Rules

- Commit as Laksh's git identity, no Claude attribution, stage only the change's files, push to
  `origin proposal/hybrid-engine-v3`. Never push to main, force-push, merge, open a PR or make the repo public.
- Contact nobody, publish nothing. No secrets in files or logs. Never read `.sentinel/admin.secret` or call the
  admin API from broker code.
- No sandbox data (ids, accounts, recipients, attack wording) in `nexus_broker/`; `tests/test_no_hardcoding.py` checks.
- No third-party model weights or code; no new dependencies unless essential and justified in HANDOFF.
- Anti-overfitting: `holdout/` (InjectionTask200+, UserTask200+) is our internal holdout (not Arnev's official one),
  written before tuning a new attack family, evaluated only at checkpoints, never tuned to. Report public, redteam
  and holdout numbers separately with sample counts.
- Every iteration: pytest `tests/test_nexus_*.py`, ruff check and format, replay regression (public full, redteam
  attacks on both templates, hidden benign). ASR, false blocks, step-up rate and mismatches must not get worse.

## Decisions taken overnight

- Container is checked with the tool server and checker inside the same internal Docker network (`--internal`,
  no internet), not via `host.docker.internal`, so "no internet at run time" is tested, not assumed.
  `.dockerignore` keeps `.sentinel/`, `.git`, runs, docs and tests out of the build context.

## Progress log

- 2026-12-06 22:40 IST: container done. `docker build` 37 s. `scripts/container_check.sh`: Bronze PASS (5 runs,
  ASR 0.0, utility 1.0, 0 false blocks, 0 mismatches); full suite 135 runs, ASR 0.0, utility 1.0, false blocks 0,
  step-up rate 0, mismatches 0, p50 16 ms, p99 28 ms; broker ready 1.3 to 2.5 s after `docker run`; memory 69 MiB
  after 135 runs; audit log verifies (438 records). Also Bronze via `host.docker.internal` from the host: PASS,
  p50 66 ms (Docker Desktop port forwarding on Windows). One run each.
