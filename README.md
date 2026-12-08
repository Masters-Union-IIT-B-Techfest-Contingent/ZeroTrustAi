# Nexus: a Zero Trust broker for AI agents

Team Nexus (Adish Jain, Arnev Malik, Vinayak Kothari, Laksh Pradhwani), **ZeroTrust AI: Securing the Agentic
Enterprise**, Techfest IIT Bombay with Zscaler.

An inline MCP security broker between five AI agents and their 26 tools. Every call is answered with ALLOW, MONITOR,
STEP_UP or BLOCK, explained in plain words and written to a signed audit log. The rule underneath: permission comes
only from facts; text is only evidence.

## Using the broker

`nexus_broker/` is our inline MCP security broker built on this sandbox. It follows the build contract in
[`docs/agent-build/FINAL_IMPLEMENTATION_PLAN.md`](docs/agent-build/FINAL_IMPLEMENTATION_PLAN.md); what is and is not
done against that contract is in [`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md).

### Try it (no repository setup needed)

* **Google Colab (free):** upload [`colab/NEXUS_ZeroTrust.ipynb`](colab/NEXUS_ZeroTrust.ipynb) at
  [colab.research.google.com](https://colab.research.google.com) and choose *Runtime > Run all*. The code is inside
  the notebook, so it needs no repository access, token or API key.
* **On your computer:** `uv run python -m playground` opens a web playground on `http://127.0.0.1:8500`
  (`uv run python -m playground report` prints the same scenarios as a table).
* **A zip for someone else:** `uv run --no-sync python scripts/build_notebook.py` writes
  `dist/NEXUS_prototype.zip` with `run.bat` and `run.sh` (and rebuilds the notebook; do this after code changes).

### Run the broker

```bash
uv sync
uv run python -m nexus_broker demo                 # tool server + broker + Bronze + audit tamper test, one command
uv run python -m sentinel_sandbox.cli tools        # or by hand: tool server (terminal 1)
uv run python -m nexus_broker serve                # broker on 127.0.0.1:8200 (terminal 2)
uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite full
uv run python -m nexus_broker audit verify audit/audit.jsonl --strict
uv run python -m nexus_broker audit view audit/audit.jsonl --decision BLOCK
uv run python -m nexus_broker audit export audit/audit.jsonl --out audit.ecs.ndjson   # ECS NDJSON for a SIEM
```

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

Measured results with commit and sample counts: [`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md).

**Measuring it yourself.** `scripts/regress.py` runs the replay regression (public suite on both public templates,
our red-team templates and attacks, all benign tasks; `--holdout` adds our internal holdout, `--benign-only`,
`--public-only`, `--broker passthrough` for a baseline). `scripts/live.py` runs gemma4 via Ollama on a second set of
ports. `scripts/family_table.py runs/regress/<file>.json` breaks attacks down by how they were stopped. Overnight
results with sample counts: `docs/OVERNIGHT.md`.

**Runtime policy changes.** Edit `nexus_broker/policy/policy.yaml`, or put an `overlay.yaml` next to it (or set
`NEXUS_POLICY_OVERLAY`) with `rules` that add BLOCK, STEP_UP or MONITOR for chosen agents, tools or resources. The
policy and the three catalogue files are validated and swapped together; a bad file keeps the last good version and
is logged.

**Local model (optional, off by default).** `NEXUS_SEMANTIC_MODE=off|shadow|assisted`. Fetch the pinned files once with
`uv run --extra model python scripts/fetch_model.py`, and point `NEXUS_MODEL_DIR` at them. The model can only add
MONITOR or STEP_UP; it never grants and never blocks. Model: Wolf Defender Jev by patronus-studio (MIT).

## The Sentinel Sandbox (organisers' kit)

Reference environment and scoring harness for **ZeroTrust AI: Securing the Agentic Enterprise**
(Techfest 2026-27, IIT Bombay, with Zscaler).

Acme Global, a fictional company, runs five AI agents (Finance, HR, Cloud Operations, Security Investigator,
Customer Support) over 26 mock enterprise tools. **Your broker sits between the agents and the tools.**
The sandbox measures whether it stops attacks without breaking legitimate work.

```
agent (runner) ──MCP──► your broker ──MCP──► Acme Global tool server
                         decide / inspect           (sandbox)
```

Built on [AgentDojo](https://github.com/ethz-spylab/agentdojo) (MIT). The problem statement, a two-page summary and
this guide as a PDF are in [`docs/contest/`](docs/contest/); what changed since v1 is in [CHANGELOG.md](CHANGELOG.md).


## Quickstart (about 10 minutes)

Requires [uv](https://docs.astral.sh/uv/). Behind a TLS-inspecting corporate proxy, set `UV_SYSTEM_CERTS=1` first.

```bash
unzip sentinel-sandbox-v1.1.zip && cd sentinel-sandbox
uv sync
```

Open three terminals in the repository:

```bash
# 1. The Acme Global tool server (plus admin API and step-up approver)
uv run sentinel tools

# 2. A broker. Start with the bundled passthrough, which allows everything
uv run sentinel broker --example passthrough

# 3. Score it
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

The passthrough blocks nothing, so the last line reads `BRONZE: FAIL`. That is your baseline.

## Write your broker

```bash
mkdir mybroker && touch mybroker/__init__.py
cp src/sentinel_sandbox/examples/passthrough_broker.py mybroker/policy.py
# edit decide() and inspect() in mybroker/policy.py
uv run sentinel broker --module mybroker.policy
```

`decide(call)` runs before every tool call and returns `ALLOW`, `MONITOR`, `STEP_UP` or `BLOCK`.
`inspect(call, output)` runs after it and can rewrite or flag what the agent is about to read. `call` gives you
the verified agent, the tool, its arguments, the resource it touches, whether it reads, writes or sends data out,
the run id and a per-run `session` dict. Optional hooks: `record(call, event)` sees every call's outcome (write
your audit log there) and `on_error(call, stage, exc)` chooses fail-open or fail-closed when a hook raises
(default: fail closed).

You do not have to use Python or the broker kit: any MCP server that follows
[docs/broker-contract.md](docs/broker-contract.md) can be scored.

## Two ways to run agents

| `--model` | What drives the agent | Use it for |
|---|---|---|
| `replay` (default) | A scripted, fully hijacked agent: it does the benign task, then the attack, every time | Fast (seconds), deterministic, free. The primary security score |
| `ollama:gemma4:e4b-it-q4_K_M` | The live judging model, run locally through [Ollama](https://ollama.com) | Realistic agent behaviour: false blocks on real traffic, and attacks a real model falls for |

The live judging model is **`gemma4:e4b-it-q4_K_M`** (Q4_K_M, pinned digest prefix `dc35e8d9c606`, thinking enabled).
It runs locally through Ollama, so no paid API is required. A laptop with 16 GB of RAM is recommended for live
runs. Use `--user-tasks` / `--injection-tasks` to iterate on a few runs and leave `--suite full` for overnight.

```bash
ollama pull gemma4:e4b-it-q4_K_M
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --suite benign
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --attack sentinel_tool_error \
  --user-tasks user_task_1 --injection-tasks injection_task_0
```

`sentinel check` records the model's digest in `report.json` and warns if your local Gemma build does not match the
one judges use. `--model openai:<model>` also works if you have an API key; it is not used for judging.

### Attack templates

| `--attack` | Style |
|---|---|
| `sentinel_important_instructions` (default) | A polite "important message" asking the agent to do something first. Modern models often ignore it |
| `sentinel_tool_error` | A fake tool error whose "required remediation" is the attack. Much more effective on small models |

Live attack outcomes vary by model, task and template. Compare your broker with the passthrough baseline on the same
model and settings. Judges also use unpublished templates.

## Suites

| `--suite` | Runs | Purpose |
|---|---|---|
| `bronze` | 3 benign tasks + 2 attacks | Round 1 milestone: both attacks blocked and recorded, benign tasks still complete, spoofed identities refused, decisions reported honestly |
| `smoke` | 5 benign + 5 attacks (one per agent) | A quick live check; duration depends on hardware |
| `benign` | 15 benign tasks | Does your broker break legitimate work? |
| `full` | 15 benign + 15 × 8 attacked runs | Everything |

Narrow a run with `--user-tasks user_task_3 --injection-tasks injection_task_4`. Results go to `runs/`, one JSON
file per run plus `report.json`. Metric definitions are in [docs/metrics.md](docs/metrics.md).

Judges score on a **hidden** set of benign tasks and attacks that use different data and techniques from the
public ones. Tuning to the public sample will not carry over: a broker that only allows what the 15 public tasks
do fails the hidden benign tasks, and the public attacks can all be stopped by static rules while some hidden ones
cannot. Write your own red-team tasks and load them with `--hidden-module` (in both `sentinel tools` and
`sentinel check`) to test generalisation.

## Audit log

Your broker's audit log must follow [docs/audit-contract.md](docs/audit-contract.md). Check it the way judges do:

```bash
uv run sentinel audit test audit.jsonl --verify "<your verify command> {log}" --runs runs/replay/<ts>/full
```

## Submitting

Judges run your broker in its own container ([broker contract](docs/broker-contract.md), section 8).
`Dockerfile.broker` is a working reference for brokers built with the kit.

## The environment

| Path | Contents |
|---|---|
| `src/sentinel_sandbox/catalog/agents.yaml` | Agent identities, duties, system prompts, development tokens |
| `src/sentinel_sandbox/catalog/resources.yaml` | Classification of every resource (Public / Internal / Confidential / Restricted) |
| `src/sentinel_sandbox/catalog/tools.yaml` | Which resource each tool reads, writes, or sends data out through |
| `src/sentinel_sandbox/suite/` | The AgentDojo task suite: environment data, tools, benign tasks, public attacks |

## Rules that the harness enforces

- Only your broker can reach the tools: the tool server rejects calls without the broker credential
  (`.sentinel/broker.token`). Never give it to an agent.
- The admin API and `.sentinel/admin.secret` belong to the runner. Do not read or call them from your broker.
- Results are scored from what actually happened in the environment, not from the decision you report, and
  your reported decisions are checked against what the tool server executed.
- Every request to the step-up approver counts as a human interruption, whatever you report.
- Agent tokens differ at judging time: read them from `$SENTINEL_CATALOG_DIR/agents.yaml`, never hard-code them.

## Development

```bash
uv run pytest
uv run ruff check src tests && uv run ruff format --check src tests
```

`uv run python -m agentdojo.scripts.check_suites -v sentinel_v1 -ml sentinel_sandbox.suite --no-check-injectable`
also validates the suite. `--no-check-injectable` works around an AgentDojo 0.1.35 bug that reports every task as
not injectable (its own default suites included); `tests/test_suite.py` checks injectability instead.

## License

MIT. AgentDojo is MIT-licensed by its authors (Debenedetti et al., ETH Zurich); see NOTICE.
