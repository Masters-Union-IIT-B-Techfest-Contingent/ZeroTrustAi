# Nexus ZeroTrust Live Demo — MCP Proof, Cross-Agent & Prompt-Injection Implementation Plan

> **For agentic workers:** Follow Superpowers TDD (`test-driven-development`) and `verification-before-completion`.

**Goal:** Prove live MCP JSON-RPC 2.0 transport and code provenance, expose all 31 playable test cases including cross-agent communication and direct/indirect prompt injection, and deliver a responsive NeuroCīvitās-styled Colab + Gemma 4 live demo.

**Architecture:** `World` wraps an in-process MCP `Server("nexus-broker")` Streamable HTTP app (`POST /mcp`), capturing exact JSON-RPC 2.0 frames and mapping fired policy rules to live source files via `playground/provenance_map.py`. `api/index.py` exposes `/mcp`, provenance/Ollama endpoints, and multi-agent `ask_agent` delegation. `playground/console.html` presents all 31 scenarios, MCP wire traces, live code snippets, and interactive Gemma 4 injection controls.

**Tech Stack:** Python 3.12, `mcp==2.3.0`, Starlette, OpenAI client (Ollama), vanilla HTML/CSS/JS, Pytest, Uvicorn.

**Spec:** `docs/superpowers/specs/2026-12-18-nexus-demo-mcp-provenance-design.md`

## Global Constraints
- Never modify anything inside `nexus_broker/`.
- Keep `SCENARIOS` in `playground/scenarios.py` at 21 core items (13 attack, 8 benign) so `tests/test_playground_validation.py` passes unmodified.
- Keep `scripts/check_live_demo.py` 15/15 PASS.

## Tasks
- [x] **Task 1:** Save Superpowers spec & plan docs.
- [x] **Task 2 (TDD):** Wire real in-process MCP Streamable HTTP (`POST /mcp`, `tools/list`, `tools/call`) and `mcp_trace` capture into `playground/world.py` (`tests/test_demo_mcp_transport.py`).
- [x] **Task 3 (TDD):** Create `playground/provenance_map.py` and add `/api/provenance/guide`, `/api/code`, `/api/mcp/tools`, `/api/ollama/status`, `/mcp` to `api/index.py` (`tests/test_demo_provenance.py`).
- [x] **Task 4 (TDD):** Add 10 `EXTENDED_SCENARIOS` + category metadata in `playground/scenarios.py`, attach `mcp_trace` & `provenance` in `playground/app.py` and `api/index.py` (`tests/test_demo_extended_scenarios.py`).
- [x] **Task 5 (TDD):** Upgrade `_agent_run` / `/api/agent` with direct/indirect prompt injection, cross-domain probe toggle, and real cross-agent `ask_agent` delegation (`tests/test_demo_agent_delegation.py`).
- [x] **Task 6:** Rebuild fluid `playground/console.html` in NeuroCīvitās aesthetic and update `colab/Nexus_Live_Playground.ipynb` with GPU Ollama + raw MCP proof.
- [x] **Verification:** Run full pytest suites, `node --check`, DOM ID check, notebook AST check, and live Uvicorn E2E checks (`scripts/check_live_demo.py` + all new routes).
