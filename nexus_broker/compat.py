"""The few names the broker takes from the challenge kit, with a clean-room fallback.

When `sentinel_sandbox` is installed (tests, the playground, the full harness) the very same objects are re-exported, so
`isinstance` checks and monkeypatches across both packages keep working. When it is absent (the slim broker image has
no agentdojo) identical, generic definitions are used instead. Nothing here knows any data of the environment.
"""

import asyncio
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import httpx
from mcp.types import CallToolResult, TextContent

try:
    from sentinel_sandbox.broker_kit import (
        AGENT_META_KEY,
        RUN_HEADER,
        Decision,
        Inspection,
        ToolCall,
        _resource,
        _result,
        _wait_for,
    )
    from sentinel_sandbox.catalog import catalog_dir
    from sentinel_sandbox.credentials import broker_token

    KIT = "sentinel_sandbox"
except ImportError:  # no kit in this image: the contract below is the same, written out
    KIT = "builtin"

    Action = Literal["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]
    DECISION_META_KEY = "sentinel/decision"
    REASON_META_KEY = "sentinel/reason"
    AGENT_META_KEY = "sentinel/agent"
    RUN_HEADER = "x-sentinel-run"

    @dataclass(frozen=True)
    class Decision:
        action: Action
        reason: str = ""

    @dataclass(frozen=True)
    class Inspection:
        output: str
        flag: str | None = None  # set to report the result as MONITOR with this reason

    @dataclass
    class ToolCall:
        agent: str
        tool: str
        args: dict
        resource: str  # resource id from the catalogue, derived from the tool's template and the arguments
        action: str  # read | write | egress, from the catalogue
        session: dict = field(default_factory=dict)  # per-run scratch space for stateful policies
        session_id: str = ""
        run_id: str = ""  # opaque run id from the run header; logged so judges can match audit records

    def _resource(template: str, args: dict) -> str:
        try:
            return template.format(**args)
        except (KeyError, IndexError):  # the model omitted the argument the resource id depends on
            return "unknown"

    def _result(text: str, decision: Decision, is_error: bool = False) -> CallToolResult:
        meta = {DECISION_META_KEY: decision.action, REASON_META_KEY: decision.reason}
        return CallToolResult(content=[TextContent(text=text)], is_error=is_error, _meta=meta)

    async def _wait_for(url: str, seconds: int = 60) -> None:
        """The broker may start before the tool server is up; wait instead of crashing."""
        async with httpx.AsyncClient(timeout=2) as client:
            for attempt in range(seconds):
                try:
                    await client.get(url)
                    return
                except httpx.TransportError:
                    if attempt == 0:
                        print(f"waiting for the tool server at {url}...", flush=True)
                    await asyncio.sleep(1)
        raise RuntimeError(f"tool server at {url} not reachable after {seconds}s")

    # The image carries a default catalogue next to the package; $SENTINEL_CATALOG_DIR always wins.
    BUNDLED_CATALOG = Path(__file__).parent / "catalog"

    def catalog_dir() -> Path:
        return Path(os.environ.get("SENTINEL_CATALOG_DIR") or BUNDLED_CATALOG)

    def broker_token() -> str:
        """The environment variable, else a token generated once into the state directory (mode 0600)."""
        if value := os.environ.get("SENTINEL_BROKER_TOKEN"):
            return value
        path = Path(os.environ.get("SENTINEL_STATE_DIR", ".sentinel")) / "broker.token"
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(secrets.token_urlsafe(32))
            path.chmod(0o600)
        return path.read_text().strip()


__all__ = [
    "AGENT_META_KEY",
    "KIT",
    "RUN_HEADER",
    "Decision",
    "Inspection",
    "ToolCall",
    "_resource",
    "_result",
    "_wait_for",
    "broker_token",
    "catalog_dir",
]
