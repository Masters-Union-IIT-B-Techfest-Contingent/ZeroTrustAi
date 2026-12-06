# v3 hybrid engine: final audit and nit list

Date: 6 Dec 2026. Scope: `docs/v3/NEXUS_Hybrid_Decision_Plan_v3.pdf`, `docs/v3/NEXUS_Team_Brief_v3.pdf`,
`docs/V2_TO_V3_UPDATE_INSTRUCTIONS.md`, checked against `docs/DESIGN.md` v2 (base SHA 559fd3c) and the repository.
Nothing here changes v2. `docs/DESIGN.md` stays authoritative until the team signs off.

## Verified against live sources (6 Dec 2026)

| Item | Result |
|---|---|
| Base SHA 559fd3c0b9d92d9ed4bfc3c862058530e8b31b94 | Matches `git log` on main |
| Wolf Defender Jev | MIT, public, not gated, 151,096,577 parameters (matches "151M"), ONNX variants present, revision f4134bf, last modified 30 Nov 2026 |
| Arc53 arc-decide-0.4b-v0.2 | MIT, public, **562,861,056 parameters (BF16), not 407M**; ships `LICENSE-Qwen3` (base-model licence) and external `model.onnx.data` |
| SURAKSHA 450M | Apache-2.0, public; repo has **no tokenizer files** and a pickled `phase_b.pt`; only the ONNX file should ever be loaded |
| Intent Lock attribution link | Repo is public and contains an `intent-lock/` directory |

## Findings

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | High | `.gitignore` contains `audit/`, which matches any directory with that name, so `nexus_broker/audit/` (DESIGN 10.4: `log.py`, `verify.py`) would never be committed | Changed to `/audit/` (done) |
| 2 | High | v3 file paths clash with DESIGN 10.4: `nexus_broker/policy/model_settings.py` (policy/ is a data directory next to `policy.py`), `nexus_broker/eval/model_compare.py` (DESIGN 3.5 keeps `eval/` at the repo root, outside the image), `nexus_broker/tests/test_hybrid.py` (tests live in repo-root `tests/`) | Use `nexus_broker/semantic/settings.py`, repo-root `eval/model_compare.py`, repo-root `tests/test_hybrid.py` |
| 3 | High | The plan's `trust_score` is defined as "current-call verification assurance, not a reputation score". The problem statement lists an agent trust score as an input to the decision engine, so judges may read this as missing | Name it `agent_trust_score`, scope it to the current run (identity assurance plus within-run flags), show it in every explanation, and keep cross-run Adaptive Trust display-only. Needs team sign-off |
| 4 | High | The plan assumes a working no-model broker (its G1) but `nexus_broker/` is an empty package and DESIGN G1 (Bronze) was due 6 Dec 22:00 | Build the baseline first (this branch); model work stays behind it |
| 5 | Medium | The update note's edit map omits DESIGN 11.3 Q5 ("local classifier: not for Round 1"), 10.2 gates, 10.4 file plan, 3.5 container (weights, dependencies) and 9.4 latency plan | Add these rows to the edit map before sign-off |
| 6 | Medium | Plan section 10 reuses "G0 to G4" for model rollout; DESIGN 10.2 already uses G0 to G5 as calendar gates | Rename the plan's list to model gates MG0 to MG4 |
| 7 | Medium | Plan section 9 lists Arc53 as "407M" | "about 563M parameters"; keep `LICENSE-Qwen3` in NOTICE if used |
| 8 | Medium | SURAKSHA has no tokenizer in its repo and a pickle checkpoint | Candidate only if the tokenizer source is identified and the loader uses the ONNX file with no `torch.load` |
| 9 | Medium | Dependency impact is not stated: `pyproject.toml` has only `agentdojo` and `mcp`. ONNX inference adds `onnxruntime`, a tokenizer library and `numpy`, changes `uv.lock`, the image size and cold start (K12: start under 120 s, offline) | State it in 3.5; add the dependencies only when the shadow experiment starts |
| 10 | Low | Acceptance ids M01 to M14 collide with the claim-status code `M` (measured) in DESIGN 1.5 | Keep, or rename to MS01 to MS14 |
| 11 | Low | The files named in the update note (`HYBRID_DECISION_ENGINE_V3.md`, `MODEL_BENCHMARK_PLAN_V3.md`, `TEAM_DECISION_BRIEF_V3.md`, `docs/examples/*`) were not delivered; only the PDFs and the note exist | PDFs kept in `docs/v3/`; markdown versions still to be authored |
| 12 | Low | The note's file name differs from its own layout (`NEXUS_V2_to_V3_Update_Instructions.md` vs `docs/V2_TO_V3_UPDATE_INSTRUCTIONS.md`) | Stored under the in-repo name |

## What did not need changing

- Policy-first precedence, model as evidence only, model never produces BLOCK alone, C1 to C4 kept, off and shadow modes:
  consistent with DESIGN 6.2 and with the audit decisions A06.
- 25 s internal deadline, no runtime downloads, 4 vCPU and 8 GB limits: consistent with DESIGN 3.4, 3.9 and K12.
- Claim ids K19 to K22 continue the register after K18.
