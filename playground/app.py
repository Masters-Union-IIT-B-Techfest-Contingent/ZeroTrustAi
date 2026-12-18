"""The playground's local web server. Everything it can touch is the in-memory fictional company."""

import json
import shutil
import tempfile
import threading
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

from nexus_broker import dashboard, semantic
from nexus_broker.audit.verify import verify_log
from playground import policy_lab, provenance_map, scenarios
from playground.validation import recorded_results
from playground.world import World
from sentinel_sandbox.catalog import load

PAGE = Path(__file__).with_name("page.html")


def records(world: World) -> list[dict]:
    return [r for r in dashboard.tail_records(world.audit_path) if r.get("event") == "tool_call"]


def tamper_demo(world: World) -> dict:
    """Edit one record in a copy of the log, keep its stored hash and signature, and verify both files."""
    original = verify_log(world.audit_path)
    folder = Path(tempfile.mkdtemp(prefix="nexus-tamper-"))
    copy = folder / "audit.jsonl"
    lines = world.audit_path.read_text(encoding="ascii").splitlines()
    head = world.audit_path.with_name(world.audit_path.name + ".head")
    shutil.copy(head, folder / head.name)
    index = next((i for i, line in enumerate(lines) if '"event":"tool_call"' in line), len(lines) - 1)
    record = json.loads(lines[index])
    before = record["decision"]
    record["decision"] = "ALLOW" if before != "ALLOW" else "BLOCK"
    lines[index] = json.dumps(record, sort_keys=True, separators=(",", ":"))
    copy.write_text("\n".join(lines) + "\n", encoding="ascii")
    changed = verify_log(copy)
    shutil.rmtree(folder, ignore_errors=True)
    return {
        "index": index,
        "original": {"ok": original.ok, "message": original.message, "records": original.records},
        "tampered": {"ok": changed.ok, "message": changed.message},
        "edit": f"record {index}: decision {before} changed to {record['decision']}",
        "key_id": world.audit.kid,
    }


def build_app() -> Starlette:
    folder = policy_lab.private_copies()
    lab = policy_lab.Lab(folder)
    world = World(semantic=semantic.from_env(), policy_file=folder / "policy.yaml")
    free_run = {"id": world.new_run()}
    guard = threading.Lock()

    def page(_request):
        return HTMLResponse(PAGE.read_text(encoding="utf-8"))

    def catalogue(_request):
        agents = {a: sorted(world.engine.granted_tools(a)) for a in load("agents")}
        listing = [
            {k: s[k] for k in ("id", "kind", "title", "about", "approve")}
            | {"category": scenarios.CATEGORY.get(s["id"], "other")}
            for s in scenarios.SCENARIOS
        ]
        ext_listing = [
            {k: s[k] for k in ("id", "kind", "category", "title", "about", "approve")}
            for s in scenarios.EXTENDED_SCENARIOS
        ]
        mode = world.engine.semantic.mode if world.engine.semantic else "off"
        changes = [
            {"id": k, "title": c["title"], "kind": c["kind"], "file": c["file"]} for k, c in policy_lab.CHANGES.items()
        ]
        tools = sorted(load("tools"))
        return JSONResponse(
            {
                "scenarios": listing,
                "extended_scenarios": ext_listing,
                "validation": recorded_results(),
                "agents": agents,
                "tools": tools,
                "model": mode,
                "changes": changes,
                "policy": world.engine.policy.current().version,
            }
        )

    async def body(request: Request) -> dict:
        # Requiring a JSON content type means another web page cannot post here without a refused preflight.
        if not request.headers.get("content-type", "").startswith("application/json"):
            raise ValueError("send JSON")
        data = await request.json()
        if not isinstance(data, dict):
            raise TypeError("send a JSON object")
        if "approve" in data and not isinstance(data["approve"], bool):
            raise TypeError("approve must be a JSON boolean")
        return data

    def handler(work):
        async def endpoint(request: Request):
            from starlette.concurrency import run_in_threadpool

            try:
                data = await body(request)

                def locked():
                    with guard:
                        return work(data)

                return JSONResponse(await run_in_threadpool(locked))
            except (ValueError, KeyError, TypeError) as e:
                return JSONResponse({"error": f"{type(e).__name__}: {e}"}, status_code=400)

        return endpoint

    def run_scenario(data):
        result = scenarios.run(world, str(data["id"]), approve=data.get("approve"))
        wanted = {result["run_id"]}
        recs = [r for r in records(world) if r.get("run_id") in wanted]
        result["records"] = recs
        for idx, step in enumerate(result["steps"]):
            rec = recs[idx] if idx < len(recs) else None
            step["provenance"] = provenance_map.step_provenance(step, rec)
        if data.get("compare", True):
            bare = scenarios.run(world, str(data["id"]), protected=False)
            result["without_broker"] = {"happened": bare["happened"]}
        stake = scenarios.STAKES[str(data["id"])]
        failure = stake[0] if result["kind"] == "attack" else "The requested change did not complete."
        if result["facts"] and not result["happened"]:
            failure = "The bank change was stopped, but the original payment did not complete correctly."
        result["stake"] = {"without": stake[0], "with": stake[1] if result["ok"] else failure}
        free_run["id"] = world.new_run()
        world.reset({})
        return result

    def free_call(data):
        world.approve_answer = bool(data.get("approve"))
        args = data.get("args") or {}
        if not isinstance(args, dict):
            raise TypeError("args must be a JSON object")
        agent = str(data["agent"])
        token = data.get("token")
        reply = world.call(agent, str(data["tool"]), args, run=free_run["id"], token=token or None)
        return {
            "decision": reply.decision,
            "reason": reply.reason,
            "output": reply.output,
            "error": reply.is_error,
            "record": records(world)[-1],
        }

    def reset(_data):
        world.reset({})
        free_run["id"] = world.new_run()
        return {"ok": True}

    def change_policy(data):
        return lab.apply(world, str(data["id"]))

    def chain(_request):
        rows = dashboard.tail_records(world.audit_path, 60)
        keep = ("seq", "ts", "agent", "tool", "decision", "execution_status", "hash", "prev_hash")
        result = verify_log(world.audit_path)
        return JSONResponse(
            {
                "records": [{k: r.get(k) for k in keep} for r in rows],
                "ok": result.ok,
                "message": result.message,
                "total": result.records,
                "key": world.audit.kid,
            }
        )

    def verify(_data):
        return tamper_demo(world)

    def soc(_request):
        return HTMLResponse(dashboard.render_page(dashboard.summarize(dashboard.tail_records(world.audit_path))))

    def soc_data(_request):
        return JSONResponse(dashboard.summarize(dashboard.tail_records(world.audit_path)))

    app = Starlette(
        routes=[
            Route("/", page),
            Route("/soc", soc),
            Route("/soc/data", soc_data),
            Route("/api/catalogue", catalogue),
            Route("/api/chain", chain),
            Route("/api/policy", handler(change_policy), methods=["POST"]),
            Route("/api/run", handler(run_scenario), methods=["POST"]),
            Route("/api/call", handler(free_call), methods=["POST"]),
            Route("/api/reset", handler(reset), methods=["POST"]),
            Route("/api/tamper", handler(verify), methods=["POST"]),
        ]
    )
    # The hosted demo (api/index.py: presenter console, Lab, Ask) reaches the same world and lock.
    app.state.world = world
    app.state.guard = guard
    app.state.lab = lab
    return app
