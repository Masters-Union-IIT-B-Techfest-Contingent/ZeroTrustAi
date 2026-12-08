"""The whole system in one process: the real sandbox environment and its 26 tools, the real broker pipeline, no ports
and no network. Used by the playground, the Colab notebook and the release-gate tests.

Lives outside nexus_broker/ on purpose: this side may know the sandbox's data, the broker may not.
"""

import asyncio
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path

from nexus_broker.audit.log import AuditLog
from nexus_broker.engine import Engine
from nexus_broker.policy import POLICY_FILE, PolicyStore
from nexus_broker.server import Pipeline
from sentinel_sandbox.catalog import load
from sentinel_sandbox.tool_server import EnvironmentHolder


@dataclass
class Reply:
    decision: str
    reason: str
    output: str
    is_error: bool


class World:
    def __init__(self, injections: dict | None = None, approve=False, audit_dir: str | Path | None = None,
                 policy_file: str | Path = POLICY_FILE, semantic=None):  # fmt: skip
        self.holder = EnvironmentHolder()
        self.audit_dir = Path(audit_dir or tempfile.mkdtemp(prefix="nexus-"))
        self.audit_path = self.audit_dir / "audit.jsonl"
        self.audit = AuditLog(self.audit_path, "local-playground-token")
        self.engine = Engine(PolicyStore(policy_file), self.audit, semantic)
        self.approvals: list[dict] = []
        self.upstream_calls: list[tuple[str, dict]] = []
        self.approve_answer = approve  # bool, or a function(payload) -> bool
        self.pipeline = Pipeline(self.engine, None, approver=self._approver)
        self.injections = injections or {}
        self.reset()

    def reset(self, injections: dict | None = None) -> None:
        """A fresh copy of the fictional company, with attack text planted in the chosen places."""
        if injections is not None:
            self.injections = injections
        from sentinel_sandbox.suite import task_suite

        self.holder.env = task_suite.load_and_inject_default_environment(self.injections)
        self.upstream_calls.clear()
        self.approvals.clear()

    @property
    def env(self):
        return self.holder.env

    async def _approver(self, payload: dict, timeout: float) -> bool:
        self.approvals.append(payload)
        answer = self.approve_answer
        return bool(answer(payload)) if callable(answer) else bool(answer)

    async def upstream(self, tool: str, args: dict, agent: str) -> tuple[str, bool]:
        self.upstream_calls.append((tool, dict(args)))
        text, error = self.holder.call(agent, tool, dict(args))
        return (error, True) if error else (text, False)

    def headers(self, agent: str, run: str, token: str | None = None) -> dict:
        if token is None:
            token = load("agents").get(agent, {}).get("dev_token", "")
        return {"authorization": f"Bearer {token}", "x-sentinel-agent": agent, "x-sentinel-run": run}

    async def acall(self, agent: str, tool: str, args: dict, run: str = "run-1", token: str | None = None) -> Reply:
        result = await self.pipeline.call(self.headers(agent, run, token), tool, args, self.upstream)
        meta = result.meta or {}
        text = "\n".join(c.text for c in result.content)
        return Reply(meta.get("sentinel/decision"), meta.get("sentinel/reason", ""), text, bool(result.is_error))

    def call(self, agent: str, tool: str, args: dict, run: str = "run-1", token: str | None = None) -> Reply:
        return asyncio.run(self.acall(agent, tool, args, run, token))

    @staticmethod
    def new_run() -> str:
        return uuid.uuid4().hex[:12]
