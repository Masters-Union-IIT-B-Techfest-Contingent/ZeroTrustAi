# Implementation status (8 Dec 2026)

Words used:
IMPLEMENTED = exercised in the broker; MEASURED = run on this build with counts; nothing here is independently
VALIDATED.

## Audit findings F01-F20

| ID | What the code does now | Check (tests/) |
|---|---|---|
| F01 | Decimal amounts; only the exact full invoice amount | `test_f01_*` |
| F02 | One in-flight payment per invoice; an unknown outcome is never retried in the run | `test_f02_*` |
| F03 | Protected data to the person it describes: MONITOR; to a colleague: STEP_UP; outside: BLOCK | `test_f03_*` |
| F04 | Internal and Public values tracked with a narrow gate; Internal to outside: STEP_UP | `test_f04_*` |
| F05 | Protected values cannot be written to a lower field or another person's record | `test_f05_*` |
| F06 | Identity, grant and ceiling run before anything that can fail open | `test_f06_*` |
| F07 | All places a value was seen are kept; strongest class wins; reclassification applies | `test_f07_*` |
| F08 | `dispatched_unknown` with `executed: null` | `test_f02_f08_*` |
| F09 | Evicted or truncated history is marked; egress then asks a human | `test_f09_*` |
| F10 | Approval bound to arguments, policy and facts; rechecked before dispatch | `test_f10_*` |
| F11 | Log keeps identifiers; free text, accounts, salaries, addresses redacted or masked | `test_f11_*` |
| F12 | Authority per (tool, field) in policy | `test_f12_*` |
| F13 | Model adapter with off / shadow / assisted; ships off (see below) | `test_semantic_engine.py` |
| F14 | Policy, overlay and catalogue validated and swapped as one snapshot | `test_f14_*` |
| F15 | Partly: replay numbers below; no image digest, no live run on this build unless listed | |
| F16 | Partly: README and this file are current | |
| F17 | `/soc` accepts the token as a browser password; static export unchanged | `test_nexus_dashboard.py` |
| F18 | No approval budget block; a warning signal after 3 | `test_f18_*` |
| F19 | Tamper cases; strict mode needs key and head; no external anchoring | `test_f19_*` |
| F20 | No time left: BLOCK before asking; after asking it stays STEP_UP | `test_f20_*` |

Also fixed, not in the plan: a briefly locked head file (OneDrive, antivirus) made the next record reuse a sequence
number, which broke the chain and then blocked legitimate writes.

## Local model

Wolf Defender Jev is integrated (off, shadow, assisted) and ships off. Smoke tested only (5 samples, about 430 ms per
call); its promotion test was not run, and no result depends on it.

## Measured

Final code (8 Dec 2026). Replay: 3,602 runs (public, our red team, our holdout): attack success 0.0, tasks completed
100%, false blocks 0. Live gemma4 and the offline container (4 CPU, 8 GB, no internet) also passed. Full tables:
the security evaluation report, built by `scripts/build_submission.py` from `docs/submission/results.json`.

## Not done (needs a person, or time)

- Independent holdout written by someone else. Our holdout and red team are our own: a 0.0 attack success on them
  says nothing certain about hidden attacks.
- Arc53 fallback model: not benchmarked.

## Behaviour changes the team should know

- Corporate recipients now get STEP_UP for Confidential or Restricted data about someone else (was MONITOR).
- Run trust now takes part in decisions (MONITOR or STEP_UP only); it was display-only.
- Partial payments are blocked.
- A vendor bank change is blocked if the broker cannot read the vendor record.
- Calls without `X-Sentinel-Run` share no history.
- Audit records no longer hold raw arguments.

## Round 3 (December 2026)

See [`ROUND3.md`](ROUND3.md): hidden-text views, record dictation, SSRF, runtime `adapt`, witnessed audit, slim container,
log assistant. The numbers in "Measured" above are the Round 1 numbers; the Round 3 replay numbers are in ROUND3.md and the report.
Since 16 December four kinds of step-up are blocks (combination C7 and a reply asking a customer for a secret).

## Known limits

No view of the user's request; no atomic or idempotent remote writes, so payment safety does not hold across a
broker restart; a free paraphrase that names no record, number or address passes the leak check; instruction cues
cover six languages and nothing else; history is bounded; audit integrity rests on the broker token, the head file
and (when the stdout lines are kept) the external witness; one process serves about 400 calls a second.
