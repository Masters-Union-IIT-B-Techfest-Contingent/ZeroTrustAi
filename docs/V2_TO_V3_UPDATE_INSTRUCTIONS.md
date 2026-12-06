# Apply the NEXUS Hybrid Engine Plan to DESIGN.md v2

**Purpose:** A reviewable, low-risk **v3 addendum**, not an automatic replacement of the 43-page v2 plan.  
**Base revision:** `559fd3c0b9d92d9ed4bfc3c862058530e8b31b94`.

**Do not overwrite `docs/DESIGN.md` wholesale.** It already contains detailed identity, per-agent grants, authoritative-field checks, DLP, business rules, hot reload, audit contracts, evaluation and submission duties. `docs/HYBRID_DECISION_ENGINE_V3.md` is the proposed authoritative *delta* for model-assisted decisions once the team signs off. Until then, v2 remains authoritative.

## 1. Suggested repository layout

Copy these exact files into a **feature branch** before review:

```text
docs/HYBRID_DECISION_ENGINE_V3.md         # proposed architecture and handoff
docs/MODEL_BENCHMARK_PLAN_V3.md          # offline candidate-selection criteria
docs/V2_TO_V3_UPDATE_INSTRUCTIONS.md     # this migration note
docs/TEAM_DECISION_BRIEF_V3.md          # approval and Q&A summary
docs/examples/hybrid_decision_settings.yaml
 docs/examples/decision_context.schema.json
 docs/examples/example_decisions.json
```

The YAML and JSON files are **illustrative contracts**, not executable NEXUS policy and not validated against the current v2 parser. Keep them in `docs/examples` until the schema is implemented and tested.

## 2. Proposed edit map for docs/DESIGN.md

| v2 location | Exact change to make | Keep unchanged |
|---|---|---|
| Header / change log | State `v3 proposal, pending team sign-off`; name v2 SHA and addendum; define planned vs implemented vs measured | Deadline wording pending official portal confirmation |
| §1.1–1.3 | Add model as an **evidence source only** and the distinction between verification assurance and optional cross-run Adaptive Trust. Replace the invariant "only provenance and text scorer" with "provenance + optional semantic model" | Identity, policy, source authority, business verification and legitimate approval as sole authorization sources |
| §1.5 claim register | Add claims K19–K22 listed below, all status P. Do not claim accuracy, CPU throughput or model integration without evidence | Existing K01–K18 and their evidence |
| §1.6 alternatives | Add Wolf Defender Jev, Arc53 and SURAKSHA as *candidates*; replace categorical CPU infeasibility claim with a benchmark decision | No-model baseline as full fallback |
| §3.2 components | Propose `semantic/context.py`, `semantic/adapter.py`, one candidate model adapter, and tests. No need for a new server | Existing MCP proxy, identity, policy, state, DLP, business and audit modules |
| §3.4 lifecycle | Add **bounded inference after identity/snapshot and before adjudication**; inference errors remain unknown/incomplete; preserve 25s monotonic budget | Single approval request, exact arguments, execution_status separate from decision |
| §3.6 / §3.9 | Define semantic-provider timeout and overload behavior; model loss cannot bypass hard policy. CPU/memory limits measured for whole broker | Data sensitivity and fail-open/closed contract |
| §4.2 policy YAML | Add validated `semantic` block only when parser supports it; version it and define mode/off fallback. Illustrative YAML is in examples. | Agent tool grants, data-release and finance rules; do not weaken Bronze rules |
| §4.4 overlays | Define replace/disable-by-ID with validation if an operator is permitted to weaken C1–C4; never imply an appended STEP_UP undoes a BLOCK | Deny-overrides semantics |
| §5.2–5.4 | Keep heuristic scorer and provenance; introduce optional semantic questions and provenance-linked excerpts. Track `truncated` and `unavailable`. | Authority table; no provenance-as-user-intent claim |
| §5.5–5.7 | Ensure model output never declassifies content or makes a destination entitled; keep short-value and write-down checks | Source classifications, recipient matrix, payment/alert workflows |
| §6.1–6.5 | Replace description of `score -> decision` with policy first, model evidence second, final adjudication; define current-call trust assurance; shadow/assisted/off modes; keep C1–C4 until separately approved | Four decisions and model-readable reasons, authorization precedence, step-up budget audits |
| §7.1 audit schema | Add optional model metadata (ID, pinned hash, status, question score summary, coverage, latency) **without raw scenes**; distinguish AI recommendation from enforced decision | Signed hash chain, strict verification, sidecar, execution state |
| §9.1–9.8 | Add M01–M14 from the addendum; add evaluation variants and model timeout counts; report cold/warm p99/peak RAM | Existing E1–E8, R01–R15, matched baseline and held-out process |
| §10 gates & §11 limits | Put model selection on a **cut line** after baseline and Bronze; disclosure if shadow-only; name false positives/missing user goal as residual risk | Mandatory capability gates and independent reviewer |
| `docs/brief/` | Regenerate only after team signs off on the plan. Update decision-engine diagram and risk/trust wording, with all model performance labeled "unmeasured" | Five agents, 26 tools, Bronze and audit material |

### Claim register additions (all status PLANNED)

| ID | Proposed claim | Evidence required |
|---|---|---|
| K19 | Optional semantic model assesses injection/action-link evidence without granting authority | M02, M03, M12, adapter traces |
| K20 | Model outage does not disable identity, policy, business, DLP or audit enforcement | M01, M09; offline cold-start demo |
| K21 | Inference and full broker remain inside memory and deadline budget | M07, M09, E8 with sample counts and p99 |
| K22 | Assisted mode improves at least one held-out security metric without unacceptable regression in legitimate utility | Matched baseline/shadow/assisted E3–E6; independent holdout |

## 3. Required explicit team decisions

1. Do we approve the model as an **evidence component** rather than the source of final authorization? Recommended: yes.
2. Can `assisted` automatically escalate high-impact eligible calls to STEP_UP, but **never downgrade a hard rule**? Recommended: yes, after evaluation.
3. Should C1–C4 remain in force during first model integration? Recommended: yes, until separately benchmarked and changed via an explicit policy proposal.
4. Which model first? Recommended: Wolf Defender Jev; Arc53 challenger; SURAKSHA third, contingent on licensing and CPU validation.
5. What is the numeric promotion threshold? **Set before holdout inspection** based on the expected false-block and attack trade-off; record it in the evaluation manifest. Do not invent a post-hoc winning threshold.
6. What is the official submission cut-off? Confirm on the Techfest portal rather than relying on the team's internal 18:00 assumption.

## 4. Update order (prevents breaking integration)

**Phase A — documentation and contracts:** Agree to addendum, typed schema, policy precedence and tests. No code changes required to sign off.

**Phase B — baseline:** Prove the existing deterministic broker, Bronze, policy reload, audit verify and replay. Do not let model installation block the baseline.

**Phase C — shadow experiment:** Pin candidate weights and tokenizer in the local image; implement one adapter; run the same traces in `off` and `shadow`, record model outputs separately.

**Phase D — conditional assistance:** Promote to `assisted` only after specified gate passes. Any model-driven change must be limited to MONITOR/STEP_UP escalation; all changes to blocking combinations are separate policy changes.

**Phase E — submission:** Freeze repo SHA, model digest, policy version, requirements, audit artifacts, `sentinel check` reports, README, video and diagram. Label metrics measured only if actually run.

## 5. Do not copy these tempting but unsupported statements

- "Our model knows the user's true intent." (The broker does not see the user prompt.)
- "Wolf Defender Jev returns a correct 4-way security decision with 96% confidence." (Its option scores are not necessarily calibrated for NEXUS, and no NEXUS validation has been run.)
- "Open-source model implies zero latency or no license obligations." (Neither is correct.)
- "If the model says ALLOW, a denied policy can be overridden." (Never permitted.)
- "The AI is the policy engine." (It is semantic evidence; source-of-authority checks remain deterministic.)
- "The final custom fine-tuned model is guaranteed to improve results." (It is a future research goal.)
- "MCP inline makes this fundamentally different from every previous gateway." (MCP is a required integration point, not the novel contribution.)

## 6. Review, merge and rollback

- Send the **team brief** first, then the technical plan and benchmark criteria.
- Request explicit architecture approval from both policy and detection owners.
- Create a feature branch (for example `proposal/hybrid-engine-v3`) for addendum and examples; do **not** commit a new full `DESIGN.md` without reconciling conflicting §6 descriptions.
- Preserve a working `semantic.mode: off` fallback and fixed container behavior at all times.
- Make the model a dependency only after measured gains and actual licensing checks, never on the strength of a model-card claim alone.

**Attribution:** In the broader plan, credit the existing Intent Lock reference only for its bounded, reviewed approval-to-exact-action design pattern where directly applied. No other NEXUS modules are attributed to Intent Lock.
