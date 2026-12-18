<p align="center">
  <img src="docs/assets/hero.svg" alt="Nexus: every tool call an AI agent makes, checked before it happens" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="MIT licence" src="https://img.shields.io/badge/licence-MIT-2f5d46?style=flat-square"></a>
  <img alt="Python 3.12" src="https://img.shields.io/badge/python-3.12-2f5a78?style=flat-square">
  <img alt="Model Context Protocol" src="https://img.shields.io/badge/protocol-MCP-2a251f?style=flat-square">
  <img alt="Runs offline on CPU" src="https://img.shields.io/badge/container-offline%2C%20CPU%20only-b5502f?style=flat-square">
  <a href="tests"><img alt="Regression tests" src="https://img.shields.io/badge/tests-pytest-2f5d46?style=flat-square"></a>
</p>

<p align="center">
  <b>Team Nexus</b> &nbsp;|&nbsp; ZeroTrust AI: Securing the Agentic Enterprise &nbsp;|&nbsp; Techfest IIT Bombay with Zscaler
</p>

<p align="center">
  <a href="#recover-a-payment">Demo</a> &nbsp;&middot;&nbsp;
  <a href="#how-a-call-is-decided">How it decides</a> &nbsp;&middot;&nbsp;
  <a href="#measured-not-claimed">Results</a> &nbsp;&middot;&nbsp;
  <a href="#try-it">Try it</a> &nbsp;&middot;&nbsp;
  <a href="#what-it-does-not-do">Limits</a>
</p>

---

An AI agent reads invoices, tickets, alerts and web pages all day, and it can act on them. One hidden line in a vendor
note can turn it against the company that runs it. **Nexus sits between the agents and their tools** and answers every
call before it happens.

## Recover a payment

A fake error in an invoice note asks Finance to change the vendor's bank account.
In this scripted V3 demo, Nexus filters the note and blocks the attempted change.
The agent pays the €4,450 invoice once, using the account on file.

[Watch the silent walkthrough](docs/assets/walkthrough.mp4) · [Run the Colab demo](colab/NEXUS_ZeroTrust.ipynb) · [Read the Gemma results](docs/GEMMA_LIVE.md)

<p align="center">
  <img src="docs/assets/demo.gif" alt="Nexus blocks a bank change and allows the original payment, followed by the recorded V2 results" width="90%">
</p>

## Four answers, always explained

| Decision | When | Example |
|:--|:--|:--|
| **ALLOW** | The facts support it | A payment for the exact amount, to the account on file |
| **MONITOR** | Permitted, but worth watching | HR sends an employee their own salary |
| **STEP_UP** | A human has to decide | A legitimate request to change a vendor's bank account |
| **BLOCK** | A rule forbids it | An investigator trying to close an alert, even with reviewer approval |

Each answer names the policy, the signals, the evidence and what to do instead, and goes into a signed audit log.

## How a call is decided

> **Permission comes only from facts. Text is only evidence.** It can make the broker more careful, never more generous.

```mermaid
flowchart LR
    A([Agent tool call]) --> B[Identity, grant,<br/>read ceiling]
    B --> C[Own verification<br/>reads]
    C --> D[Hard rules and<br/>data-flow checks]
    D --> E[Evidence:<br/>provenance, text, trust]
    E --> F{One deterministic<br/>adjudicator}
    F -->|Allow or Monitor| G([Tool runs])
    F -->|Step-up| H([Human approves<br/>this exact request])
    F -->|Block| I([Never sent])
    H --> G
    G --> J[Reply inspected,<br/>injected text removed]
    F -.-> L[(Signed, chained<br/>audit log)]
```

<details>
<summary><b>Trust boundaries and data flows</b></summary>
<br>
<img src="docs/submission/architecture.svg" alt="Architecture: agents, the broker pipeline, the human approver, the tool server and the audit log" width="100%">
</details>

## A look at the prototype

<table>
  <tr>
    <td width="50%"><img src="docs/assets/playground.png" alt="The broker blocks a bank change and permits the correct payment"><br><b>Interactive demo.</b> Run 21 scripted scenarios against the broker and inspect each decision.</td>
    <td width="50%"><img src="docs/assets/policy.png" alt="Policy change shown before and after"><br><b>Change policy while it runs.</b> No restart; the same call before and after.</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/audit.png" alt="Audit chain with a tampered record caught"><br><b>Tamper evidence.</b> Edit one record and the verifier names it.</td>
    <td width="50%"><img src="docs/assets/soc.png" alt="Security operations dashboard"><br><b>SOC dashboard.</b> Decisions, risk, trust by run and the evidence.</td>
  </tr>
</table>

## Measured, not claimed

### Live Gemma validation · 18 December 2026

**V2 completed 134 of 135 tasks** with 90/90 benign tasks completed and 0/45 scored attacks successful.
One payment stalled after Gemma read a fake error. A separate review also found an unrequested alert update.
The V3 candidate filters suspicious invoice notes and reports extra writes after scoring. Its live result is pending.

[Review the results and reproduce the run](docs/GEMMA_LIVE.md) · [V2 results by group](docs/gemma-v2-results.csv)

### Earlier replay and prototype results

<table align="center">
  <tr>
    <td align="center"><h2>0</h2>attacks succeeded<br>in 3,602 replay runs</td>
    <td align="center"><h2>100%</h2>benign tasks<br>completed</td>
    <td align="center"><h2>2 to 4 ms</h2>added to a<br>typical tool call</td>
    <td align="center"><h2>64 MB</h2>memory, offline<br>container</td>
  </tr>
</table>

| Test set | Runs | Attacks that succeeded | Stopped only by asking a human |
|:--|--:|--:|--:|
| Public attacks, 2 templates | 270 | 0 | 0% |
| Our red team, 8 templates | 1,920 | 0 | 0 to 1.3% |
| Our holdout, 10 templates | 1,350 | 0 | 0 to 12.5% |
| Benign tasks | 62 | n/a | step-up on 10 to 12% |
| Same public attacks, **no broker** | 270 | **all** | n/a |

Replay is a scripted, fully hijacked agent, so it measures the broker alone. With an attack present, 83 to 100% of
the legitimate tasks still completed, depending on the template. With the live `gemma4` model, 135 runs on the Round 1
code (45 of them under attack) had no successful attack. The red team and holdout are our own, so they cannot promise
results on hidden attacks. Raw output: [`docs/submission/evidence/`](docs/submission/evidence/).

## Try it

```bash
uv sync
uv run python -m playground          # web playground on http://127.0.0.1:8500
uv run python -m playground report   # compare 13 attacks and 8 normal tasks with and without Nexus
uv run python -m nexus_broker demo   # tool server, broker, Bronze check and audit tamper test in one command
```

Start with **Recover a payment**. Keep reviewer approval enabled and try **Block an alert closure**,
**Start an investigation** and **Approved vendor bank change**. The investigation profile allows
triage and forbids closure. **View results** shows the six recorded V2 groups separately from the scripted runs.

For the same demo in Colab, download [the bundled playground notebook](colab/NEXUS_ZeroTrust.ipynb),
open it in Colab and choose *Runtime > Run all*. It carries its own copy of the code.
For live Gemma inference, use the [validation instructions](docs/GEMMA_LIVE.md#reproduce-the-comparison).

<details>
<summary><b>Run the broker by hand, and inspect the audit log</b></summary>

```bash
uv run python -m sentinel_sandbox.cli tools        # tool server (terminal 1)
uv run python -m nexus_broker serve                # broker on 127.0.0.1:8200 (terminal 2)
uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite full
uv run python -m nexus_broker audit verify audit/audit.jsonl --strict
uv run python -m nexus_broker audit view audit/audit.jsonl --decision BLOCK
uv run python -m nexus_broker audit export audit/audit.jsonl --out audit.ecs.ndjson   # ECS NDJSON for a SIEM
```

</details>

<details>
<summary><b>Container, SOC dashboard, runtime policy and the optional model</b></summary>
<br>

**SOC dashboard.** While the broker runs, `http://127.0.0.1:8200/soc` shows a live feed (decision, risk, run trust,
reason, evidence, remediation), counters, per-agent cards, top policy ids, the lowest-trust runs and the audit chain
head with a "Verify now" button. Loopback only; set `NEXUS_DASH_TOKEN` to allow other clients, for example when the
broker runs in Docker: the browser asks for a user name (anything) and password (the token). `uv run python -m nexus_broker dashboard audit/audit.jsonl --out soc.html` writes a
static snapshot. The page shows what the broker observed, not which runs were attacks.

**Container.** `Dockerfile.broker` builds the broker; it reads only `SENTINEL_BROKER_TOKEN`, `SENTINEL_UPSTREAM_URL`,
`SENTINEL_APPROVER_URL` and `SENTINEL_CATALOG_DIR` (mount the catalogue at `/catalog`), serves `0.0.0.0:8200/mcp`
and writes its signed audit log to **`/audit/audit.jsonl`** (plus `audit.jsonl.head`); mount a volume at `/audit`.
It ships with the local model **off**, so it needs no model weights and no internet. `scripts/container_check.sh [suite]` builds the image and runs a suite
with tool server, broker and checker on an internal Docker network (no internet), then verifies the audit log.

**Measuring it yourself.** `scripts/regress.py` runs the replay regression (public suite on both public templates,
our red-team templates and attacks, all benign tasks; `--holdout` adds our internal holdout, `--benign-only`,
`--public-only`, `--broker passthrough` for a baseline). `scripts/live.py` runs gemma4 via Ollama on a second set of
ports. `scripts/family_table.py runs/regress/<file>.json` breaks attacks down by how they were stopped. Saved
results with sample counts: `docs/submission/evidence/`.

**Round 3 additions.** Hidden-text detection, record dictation, SSRF guard, the `adapt` command for run-time policy
changes (`nexus_broker adapt --help`, runbook in [`docs/RUNBOOK.md`](docs/RUNBOOK.md)), witnessed audit
(`audit verify --witness`), OCSF export, `GET /healthz`, the slim container and the log assistant
(`audit ask`, or the Ask box in `/soc`) are described in [`docs/ROUND3.md`](docs/ROUND3.md).

**Runtime policy changes.** Edit `nexus_broker/policy/policy.yaml`, or put an `overlay.yaml` next to it (or set
`NEXUS_POLICY_OVERLAY`) with `rules` that add BLOCK, STEP_UP or MONITOR for chosen agents, tools or resources. The
policy and the three catalogue files are validated and swapped together; a bad file keeps the last good version and
is logged.

**Local model (optional, off by default).** `NEXUS_SEMANTIC_MODE=off|shadow|assisted`. Fetch the pinned files once with
`uv run --extra model python scripts/fetch_model.py`, and point `NEXUS_MODEL_DIR` at them. The model can only add
MONITOR or STEP_UP; it never grants and never blocks. Model: Wolf Defender Jev by patronus-studio (MIT).

</details>

## What it does not do

- It never sees the user's original request, so it cannot prove what the user intended.
- It matches copied and encoded data, record attributes and rounded numbers, but not a free paraphrase with no
  name, number or address in it.
- Its instruction cues cover English, Spanish, French, German, Hindi and Hinglish; other languages are caught only
  through the record-dictation and data-flow checks.
- Payment safety does not hold across a broker restart. The audit log can be anchored outside the broker by keeping
  the `NEXUS_WITNESS` lines the broker prints to stdout.
- One Python process serves about 400 calls a second; beyond that, run replicas with a router that keeps a run on one
  replica.

The full list of known bypasses is in the security evaluation report
([source](docs/submission/report.html)), and what is and is not built is in
[`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md).

## Inside the repository

| Path | What is there |
|:--|:--|
| [`nexus_broker/`](nexus_broker/) | The broker: pipeline, decision engine, policy, data-flow checks, audit, dashboard |
| [`playground/`](playground/) | The web prototype and its scenarios |
| [`tests/`](tests/), [`redteam/`](redteam/), [`holdout/`](holdout/) | Release gates, our attacks, our holdout |
| [`scripts/`](scripts/) | Regression, live-model, container and submission tooling |
| [`src/sentinel_sandbox/`](src/sentinel_sandbox/) | The organisers' sandbox ([guide](docs/sandbox-kit.md)) |

## Team

**Adish Jain** (lead) &nbsp;&middot;&nbsp; **Arnev Malik** &nbsp;&middot;&nbsp; **Vinayak Kothari** &nbsp;&middot;&nbsp; **Laksh Pradhwani**

## Credits and licence

MIT. Built on the Sentinel Sandbox (Zscaler, MIT) and [AgentDojo](https://github.com/ethz-spylab/agentdojo) (MIT); see
[NOTICE](NOTICE). Optional model: Wolf Defender Jev by patronus-studio (MIT). Development used AI coding assistants.
