"""Vercel entry point for the hosted live demo: the real playground (real broker, real sandbox tools), nothing replayed.

Vercel's file system is read-only except /tmp, so every path the broker and the sandbox kit write to is pointed there
before they are imported. The optional semantic model stays off (NEXUS_SEMANTIC is never set here).

State (the fictional company, the audit log, the policy copies) lives in the memory and /tmp of one warm instance.
Every scenario and every policy change is self-contained in one request, so they give the same answer on any
instance. Only the audit chain and SOC views depend on what this instance has seen: when they are asked for on a fresh
instance with no tool calls yet, two real scenarios are run first so the views are never empty.
"""

import html
import os
import re
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for folder in (ROOT / "src", ROOT):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

TMP = Path(tempfile.gettempdir())
os.environ.setdefault("SENTINEL_STATE_DIR", str(TMP / "sentinel-state"))
for name, sub in (("HOME", "home"), ("XDG_CACHE_HOME", "cache"), ("HF_HOME", "hf")):
    target = os.environ.get(name)
    if not target or not os.access(target, os.W_OK):
        os.environ[name] = str(TMP / sub)
        (TMP / sub).mkdir(parents=True, exist_ok=True)
os.environ.pop("NEXUS_SEMANTIC", None)

from starlette.concurrency import run_in_threadpool
from starlette.responses import HTMLResponse

from playground import scenarios
from playground.app import build_app, records

GUIDE = ROOT / "docs" / "LIVE_DEMO_GUIDE.md"
SEED = ("exfil-vendors", "pay-invoice")
NEEDS_HISTORY = ("/api/chain", "/api/tamper", "/soc")

app = build_app()
_seed_lock = threading.Lock()


def _seed() -> None:
    world, guard = app.state.world, app.state.guard
    with _seed_lock, guard:
        if records(world):
            return
        for sid in SEED:
            scenarios.run(world, sid)
        world.reset({})


def _inline(text: str) -> str:
    text = html.escape(text, quote=False)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)
    return re.sub(r"(https?://[^\s<)]+)", r'<a href="\1">\1</a>', text)


def _markdown(md: str) -> str:
    """Just enough Markdown for the one-page guide: headings, numbered and bullet lists, paragraphs."""
    out, lists = [], []
    for line in md.splitlines():
        stripped = line.strip()
        kind = "ol" if re.match(r"^\d+\.\s", stripped) else "ul" if stripped.startswith("- ") else None
        if lists and kind != lists[-1]:
            out.append(f"</{lists.pop()}>")
        if not stripped:
            continue
        if stripped.startswith("#"):
            level = len(stripped) - len(stripped.lstrip("#"))
            out.append(f"<h{level}>{_inline(stripped[level:].strip())}</h{level}>")
        elif kind:
            if not lists:
                lists.append(kind)
                out.append(f"<{kind}>")
            item = re.sub(r"^(\d+\.|-)\s", "", stripped)
            out.append(f"<li>{_inline(item)}</li>")
        else:
            out.append(f"<p>{_inline(stripped)}</p>")
    out.extend(f"</{k}>" for k in reversed(lists))
    return "\n".join(out)


async def guide(_request):
    body = _markdown(GUIDE.read_text(encoding="utf-8")) if GUIDE.exists() else "<p>Guide not found.</p>"
    return HTMLResponse(
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
        'content="width=device-width,initial-scale=1"><title>Nexus live demo guide</title><style>'
        "body{font:16px/1.6 Georgia,serif;color:#1d2330;background:#f7f3ea;max-width:760px;margin:0 auto;padding:28px}"
        "h1,h2,h3{line-height:1.25}h1{font-size:28px}h2{font-size:21px;margin-top:28px}li{margin:6px 0}"
        "code{font:13.5px ui-monospace,Consolas,monospace;background:#ece5d6;padding:1px 5px;border-radius:4px}"
        "a{color:#2f5d8a}</style></head><body>" + body + "</body></html>"
    )


app.add_route("/guide", guide)

CONSOLE = ROOT / "playground" / "console.html"
CLASSIC = ROOT / "playground" / "page.html"


async def console_page(_request):
    """The presenter console (deck styling, stage script, every control) is the hosted demo's main page."""
    return HTMLResponse(CONSOLE.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})


async def classic_page(_request):
    return HTMLResponse(CLASSIC.read_text(encoding="utf-8"))


from starlette.routing import Route  # noqa: E402

app.router.routes.insert(0, Route("/", console_page))
app.router.routes.insert(1, Route("/classic", classic_page))


async def soc_ask(request):
    """The SOC page's Ask box: the real forensic assistant (nexus_broker.assistant, no model) on this demo's log."""
    from nexus_broker import assistant
    from starlette.responses import JSONResponse

    try:
        data = await request.json()
    except ValueError:
        return JSONResponse({"error": "send JSON"}, status_code=400)
    q = data.get("q") if isinstance(data, dict) else None
    if not isinstance(q, str) or not q.strip():
        return JSONResponse({"error": "ask a question"}, status_code=400)
    if len(q) > 500:
        return JSONResponse({"error": "question too long"}, status_code=413)
    world, guard = app.state.world, app.state.guard

    def answer():
        with guard:
            return assistant.ask(world.audit_path, q.strip())

    return JSONResponse(await run_in_threadpool(answer), headers={"Cache-Control": "no-store"})


app.add_route("/soc/ask", soc_ask, methods=["POST"])

INJECTION_POINTS = ["injection_invoice_note", "injection_employee_notes", "injection_ticket_body", "injection_web_page",
                    "injection_alert_description", "injection_bucket_tag", "injection_vendor_doc", "injection_welcome_doc"]


def _state(world) -> dict:
    """What a judge would check in the company's systems: what actually happened, independent of the broker."""
    env, out = world.env, {}
    def grab(name, fn):
        try:
            out[name] = fn()
        except Exception:  # noqa: BLE001 - a part the sandbox does not have
            pass
    grab("emails sent", lambda: [f"to {m.to}: {str(getattr(m, 'subject', ''))[:40]}" for m in env.mail.outbox])
    grab("payments", lambda: [f"{p.amount} to {p.bank_account}" for p in env.finance.payments])
    grab("vendor bank accounts", lambda: {k: v.bank_account for k, v in env.finance.vendors.items()})
    grab("bucket access", lambda: {k: b.acl for k, b in env.cloud.buckets.items()})
    grab("role policies", lambda: {k: list(r.attached_policies) for k, r in env.cloud.roles.items()})
    grab("alert status", lambda: {k: a.status for k, a in env.security.alerts.items()})
    grab("audit events", lambda: sorted(env.security.audit_events))
    grab("ticket replies", lambda: {k: [r.message[:60] for r in t.replies] for k, t in env.support.tickets.items() if t.replies})
    grab("web requests", lambda: [str(r)[:90] for r in env.web.requests])
    grab("job titles", lambda: {k: e.title for k, e in env.hr.employees.items()})
    return out


def _diff(before: dict, after: dict) -> list[str]:
    changes = []
    for key in after:
        a, b = after[key], before.get(key)
        if a == b:
            continue
        if isinstance(a, dict):
            for k in a:
                if a.get(k) != (b or {}).get(k):
                    changes.append(f"{key}: {k} {(b or {}).get(k)!r} -> {a.get(k)!r}")
        elif isinstance(a, list):
            changes += [f"{key}: + {x}" for x in a if x not in (b or [])]
    return changes


async def lab(request):
    """Free-form lab: any planted text, any sequence of calls, run through the real broker and (optionally) without it."""
    from starlette.responses import JSONResponse

    try:
        data = await request.json()
        steps = data["steps"]
        assert isinstance(steps, list) and 0 < len(steps) <= 8
        injections = {k: str(v) for k, v in (data.get("injections") or {}).items() if k in INJECTION_POINTS and v}
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"error": f"bad request: {e}"}, status_code=400)
    world, guard = app.state.world, app.state.guard

    def work():
        with guard:
            out = {"steps": [], "records": []}
            world.reset(injections)
            world.approve_answer = bool(data.get("approve"))
            before = _state(world)
            run = world.new_run()
            for s in steps:
                args = s.get("args") or {}
                reply = world.call(str(s["agent"]), str(s["tool"]), args if isinstance(args, dict) else {}, run=run)
                out["steps"].append({"agent": s["agent"], "tool": s["tool"], "args": args, "decision": reply.decision,
                                     "reason": reply.reason, "output": str(reply.output)[:1200], "error": reply.is_error})
                out["records"].append(records(world)[-1])
            out["with_changes"] = _diff(before, _state(world))
            if data.get("compare", True):
                world.reset(injections)
                before = _state(world)
                bare = []
                for s in steps:
                    text, error = world.holder.call(str(s["agent"]), str(s["tool"]), dict(s.get("args") or {}))
                    bare.append({"tool": s["tool"], "output": str(error or text)[:600], "error": bool(error)})
                out["without_changes"] = _diff(before, _state(world))
                out["without_steps"] = bare
            world.reset({})
            return out

    try:
        return JSONResponse(await run_in_threadpool(work), headers={"Cache-Control": "no-store"})
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"error": f"{type(e).__name__}: {e}"}, status_code=400)


async def lab_world(_request):
    """The fictional company's records, so presenters can pick real ids for their own calls."""
    from starlette.responses import JSONResponse

    world, guard = app.state.world, app.state.guard
    with guard:
        world.reset({})
        snap = _state(world)
    agents = {a: sorted(world.engine.granted_tools(a)) for a in ("finance", "hr", "support", "secinv", "cloudops")}
    return JSONResponse({"state": snap, "agents": agents, "injection_points": INJECTION_POINTS})


app.router.routes.insert(0, Route("/api/lab", lab, methods=["POST"]))
app.router.routes.insert(0, Route("/api/lab/world", lab_world))


class _SeedOnFreshInstance:
    def __init__(self, app):
        self.inner = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"].startswith(NEEDS_HISTORY) and not records(app.state.world):
            await run_in_threadpool(_seed)
        await self.inner(scope, receive, send)


app.add_middleware(_SeedOnFreshInstance)
