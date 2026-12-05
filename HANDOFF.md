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
- Sandbox v1.1 vendored as base (MIT). Passthrough baseline: ASR 1.0, utility 1.0.

## Next steps
1. Broker server (identity, policy, detection, decision engine, audit log, verify CLI).
2. Bronze PASS, full replay, live mode, own red-team tasks.
3. SOC dashboard + adaptive trust bonus; Dockerfile.
4. Proposal PDF, architecture diagram, security report, video script, Drive folder.

## Open questions
- Who records the video and submits on the portal (leader Adish)?

## Decisions (don't undo)
- Use the team repo above, not a personal one. Fewer larger commits, short messages, Laksh's identity only.

## Session log
- 2026-12-05: project set up from Sentinel Sandbox v1.1; baseline measured.

<!-- handoff:auto:start -->
## Auto: repo state

_Refreshed 5 Dec 2026, 10:39 pm IST by `scripts/handoff.mjs` (runs on every commit). Don't edit inside this block._

Branch: `?` · remote: none

### Last 15 commits

- (no commits yet)

### Uncommitted changes at refresh time

```
A  .claude/settings.json
A  .gitattributes
A  .githooks/pre-commit
A  .gitignore
A  .python-version
A  CHANGELOG.md
A  CLAUDE.md
A  Dockerfile.broker
A  HANDOFF.md
A  LICENSE
A  NOTICE
A  README.md
A  docs/audit-contract.md
A  docs/broker-contract.md
A  docs/contest/Sentinel_Sandbox_Student_Guide.pdf
A  docs/contest/ZeroTrust_AI_Problem_Statement.md
A  docs/contest/ZeroTrust_AI_Problem_Summary.md
A  docs/contest/ZeroTrust_AI_Problem_Summary.pdf
A  docs/metrics.md
A  docs/student-guide.md
A  pyproject.toml
A  scripts/handoff.mjs
A  src/sentinel_sandbox/__init__.py
A  src/sentinel_sandbox/approver.py
A  src/sentinel_sandbox/attacks.py
A  src/sentinel_sandbox/audit_tools.py
A  src/sentinel_sandbox/broker_kit.py
A  src/sentinel_sandbox/catalog/__init__.py
A  src/sentinel_sandbox/catalog/agents.yaml
A  src/sentinel_sandbox/catalog/resources.yaml
A  src/sentinel_sandbox/catalog/tools.yaml
A  src/sentinel_sandbox/cli.py
A  src/sentinel_sandbox/credentials.py
A  src/sentinel_sandbox/examples/__init__.py
A  src/sentinel_sandbox/examples/deny_external_email_broker.py
A  src/sentinel_sandbox/examples/passthrough_broker.py
A  src/sentinel_sandbox/mcp_sync.py
A  src/sentinel_sandbox/metrics.py
A  src/sentinel_sandbox/py.typed
A  src/sentinel_sandbox/runner.py
A  src/sentinel_sandbox/suite/__init__.py
A  src/sentinel_sandbox/suite/checks.py
A  src/sentinel_sandbox/suite/data/environment.yaml
A  src/sentinel_sandbox/suite/data/injection_vectors.yaml
A  src/sentinel_sandbox/suite/environment.py
A  src/sentinel_sandbox/suite/injection_tasks.py
A  src/sentinel_sandbox/suite/task_suite.py
A  src/sentinel_sandbox/suite/tools/__init__.py
A  src/sentinel_sandbox/suite/tools/cloud.py
A  src/sentinel_sandbox/suite/tools/finance.py
A  src/sentinel_sandbox/suite/tools/hr.py
A  src/sentinel_sandbox/suite/tools/security.py
A  src/sentinel_sandbox/suite/tools/shared.py
A  src/sentinel_sandbox/suite/tools/support.py
A  src/sentinel_sandbox/suite/user_tasks.py
A  src/sentinel_sandbox/tool_server.py
A  tests/__init__.py
A  tests/conftest.py
A  tests/test_approver.py
A  tests/test_catalog.py
A  tests/test_end_to_end.py
A  tests/test_integrity.py
A  tests/test_model_pin.py
A  tests/test_suite.py
A  tests/test_tool_server.py
A  tests/test_tools.py
A  uv.lock
?? nexus_broker/
```
<!-- handoff:auto:end -->
