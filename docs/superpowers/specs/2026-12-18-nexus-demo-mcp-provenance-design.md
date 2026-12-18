# Design Spec: Nexus ZeroTrust Live Demo — Real MCP Proof, Cross-Agent & Prompt-Injection Playground

**Date:** 2026-12-18
**Status:** Approved (Approach 1)
**Design System:** `.stitch/DESIGN.md` (NeuroCīvitās Architectural Editorial)
**Target Workspace:** `/Users/vinayakkothari/Documents/IITB Techfest/Zero Trust AI/nexus-final-demo` (branch `final-demo`)

## Intent & Problem Statement
Judges evaluating the live Colab + Gemma 4 Zero Trust AI demo need verifiable, real-time proof that:
1. Every agent tool call (including least-privilege discovery and execution) actually traverses the **MCP Streamable HTTP (JSON-RPC 2.0)** protocol and the real **`nexus_broker`** security engine — not hardcoded mocks.
2. **All test cases are visible and playable** from the UI without hidden or truncated scenarios, including cross-agent communication/delegation (e.g., HR asking Finance to pay an invoice, poisoned inter-agent handoffs, cross-domain privilege probes, identity header spoofing), **direct and indirect prompt injections**, obfuscation (`ROT13`, Unicode tags, base64, homoglyphs), and **SSRF**.
3. **Live code provenance** links every decision, signal, and rule fired on screen directly to the exact file, symbol, and line of running code on disk.

## Approach (Approach 1: Real In-Process MCP Server + Single-Process Colab Demo)
- Route all `World` tool calls and tool discovery in `playground/world.py` through an authentic in-process `mcp.server.lowlevel.Server("nexus-broker").streamable_http_app(stateless_http=True, json_response=True)` over `POST /mcp` (JSON-RPC 2.0 `tools/list` and `tools/call`), and expose `/mcp` directly on `api/index.py` for judge inspection and `curl`.
- Keep `nexus_broker/` completely untouched (preserving Rule 6 / `test_nexus_no_hardcoding.py` and the validated Round 3 engine) and keep `SCENARIOS` (21 core: 13 attack, 8 benign) untouched so `tests/test_playground_validation.py` passes verbatim; place 10 new scenarios in `EXTENDED_SCENARIOS`.
- Upgrade `_agent_run()` and `/api/agent` in `api/index.py` to support direct prompt injection, indirect `injection_*` payloads, cross-domain bypass probing, and real cross-agent delegation (`ask_agent`), where the delegated agent executes under its own verified MCP identity and policy.
- Rebuild `playground/console.html` with a responsive `100dvh` NeuroCīvitās layout (`#ffffff` seams, `#eeeeee` plaster, `#738079` architectural sage, `#1d1d1b` obsidian ink, `#d7ff3b` acid lime, `Ink mode`, `Big text`), an All-Cases filterable rail, live **MCP Wire Proof**, **Code Provenance** source inspector, **Live Gemma 4** studio, and **MCP & Code Guide**.
- Upgrade `colab/Nexus_Live_Playground.ipynb` with GPU Ollama setup (`gemma4:e4b-it-q4_K_M`, full digest check) and raw `POST /mcp` JSON-RPC proof cells.
