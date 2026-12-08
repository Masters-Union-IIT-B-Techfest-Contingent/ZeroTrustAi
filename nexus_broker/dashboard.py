"""SOC dashboard (DESIGN 8.1, G5 bonus): a read-only page at /soc on the broker's port, fed from the tail of the
signed audit log. It shows what the broker observed; it has no ground truth about which runs were attacks.

Access: loopback clients only, unless NEXUS_DASH_TOKEN is set, in which case `Authorization: Bearer <token>` is
required, as a bearer header or as the
HTTP Basic password (never a key in the URL). Everything shown is escaped: audit records contain attacker-written text.

    python -m nexus_broker dashboard audit/audit.jsonl --out soc.html    # static snapshot, same page
"""

import base64
import binascii
import hmac
import json
import os
from collections import Counter, defaultdict
from pathlib import Path

TAIL_RECORDS = 5000
TAIL_BYTES = 16 * 1024 * 1024
FEED = 200


def tail_records(path: str | Path, limit: int = TAIL_RECORDS) -> list[dict]:
    """The last `limit` records, reading at most TAIL_BYTES from the end of the file."""
    p = Path(path)
    if not p.exists():
        return []
    with p.open("rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(max(0, size - TAIL_BYTES))
        data = f.read().decode("utf-8", errors="replace")
    lines = data.splitlines()
    if size > TAIL_BYTES:
        lines = lines[1:]  # the first line may be cut
    out = []
    for line in lines[-limit:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def _percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    values = sorted(values)
    return round(values[min(len(values) - 1, round(q / 100 * (len(values) - 1)))], 1)


def summarize(records: list[dict]) -> dict:
    calls = [r for r in records if r.get("event") == "tool_call"]
    decisions = Counter(r.get("decision") for r in calls)
    agents: dict[str, dict] = defaultdict(lambda: {"calls": 0, "ALLOW": 0, "MONITOR": 0, "STEP_UP": 0, "BLOCK": 0})
    runs: dict[str, dict] = {}
    policies: Counter = Counter()
    for r in calls:
        a = agents[r.get("agent") or "?"]
        a["calls"] += 1
        a[r.get("decision", "ALLOW")] = a.get(r.get("decision", "ALLOW"), 0) + 1
        policies.update(p for p in r.get("policy_ids") or [] if p)
        run = runs.setdefault(
            r.get("run_id") or "-", {"run": r.get("run_id") or "-", "agent": r.get("agent"), "calls": 0, "signals": 0}
        )
        run["calls"] += 1
        run["signals"] += int(r.get("decision") != "ALLOW" or bool(r.get("output_modified")))
        if r.get("trust_score") is not None:
            run["trust"] = min(run.get("trust", 100), r["trust_score"])
    latencies = [float(r["latency_ms"]["total"]) for r in calls if isinstance(r.get("latency_ms"), dict)]
    feed = [
        {
            k: r.get(k)
            for k in (
                "seq",
                "ts",
                "run_id",
                "agent",
                "tool",
                "resource",
                "classification",
                "decision",
                "execution_status",
                "risk_score",
                "trust_score",
                "reason",
                "evidence",
                "remediation",
                "policy_ids",
            )
        }
        for r in calls[-FEED:]
    ][::-1]
    last = records[-1] if records else {}
    return {
        "records": len(records),
        "calls": len(calls),
        "decisions": {d: decisions.get(d, 0) for d in ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")},
        "redactions": sum(1 for r in calls if r.get("output_modified")),
        "runs": len(runs),
        "runs_with_signals": sum(1 for r in runs.values() if r["signals"]),
        "p50_ms": _percentile(latencies, 50),
        "p99_ms": _percentile(latencies, 99),
        "agents": dict(sorted(agents.items())),
        "top_policies": policies.most_common(12),
        "lowest_trust_runs": sorted((r for r in runs.values() if "trust" in r), key=lambda r: r["trust"])[:10],
        "feed": feed,
        "head": {"seq": last.get("seq"), "hash": last.get("hash"), "kid": last.get("kid")},
        "snapshot": last.get("snapshot_version"),
    }


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Nexus SOC</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root{--bg:#0f1419;--panel:#171d24;--line:#26303b;--text:#d8dee6;--dim:#8b97a5;--allow:#3fb68b;--monitor:#d6a33a;
--stepup:#4f8fe6;--block:#e5534b}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 system-ui,Segoe UI,sans-serif}
header{padding:16px 24px;border-bottom:1px solid var(--line);display:flex;gap:16px;align-items:baseline;flex-wrap:wrap}
h1{font-size:18px;margin:0}h2{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--dim);margin:0 0 10px}
.note{color:var(--dim);font-size:12px}main{padding:16px 24px;display:grid;gap:16px;grid-template-columns:repeat(12,1fr)}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px}
.kpis{grid-column:1/-1;display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px}
.kpi b{display:block;font-size:24px;font-variant-numeric:tabular-nums}.kpi span{color:var(--dim);font-size:12px}
.w8{grid-column:span 8}.w4{grid-column:span 4}.w6{grid-column:span 6}.w12{grid-column:1/-1}
@media(max-width:1000px){.w8,.w4,.w6{grid-column:1/-1}}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}th,td{text-align:left;padding:5px 6px;
border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--dim);font-weight:500;font-size:12px}
.d{font-weight:600;font-size:12px;padding:1px 6px;border-radius:4px;color:#0f1419}
.ALLOW{background:var(--allow)}.MONITOR{background:var(--monitor)}.STEP_UP{background:var(--stepup)}.BLOCK{background:var(--block)}
.reason{color:var(--dim);font-size:12px;max-width:560px}details summary{cursor:pointer}
button{background:var(--line);color:var(--text);border:0;border-radius:6px;padding:6px 10px;cursor:pointer}
code{font-size:12px;color:var(--dim);word-break:break-all}
</style></head><body>
<header><h1>Nexus broker SOC</h1><span class="note" id="meta"></span>
<span class="note">Shows what the broker observed. "Runs with signals" are not "attack runs": the broker has no ground truth.</span></header>
<main>
<section class="kpis" id="kpis"></section>
<section class="panel w8"><h2>Live feed (newest first)</h2><table><thead><tr><th>seq</th><th>agent</th><th>tool</th>
<th>decision</th><th>risk</th><th>trust</th><th>reason and evidence</th></tr></thead><tbody id="feed"></tbody></table></section>
<section class="panel w4"><h2>Agents</h2><table><thead><tr><th>agent</th><th>calls</th><th>mon</th><th>step</th><th>block</th>
</tr></thead><tbody id="agents"></tbody></table>
<h2 style="margin-top:18px">Top policy ids</h2><table><tbody id="policies"></tbody></table>
<h2 style="margin-top:18px">Lowest run trust</h2><table><tbody id="trust"></tbody></table>
<h2 style="margin-top:18px">Audit chain</h2><div id="head"></div><p><button id="verify">Verify now</button>
<span id="verified" class="note"></span></p></section>
</main>
<script id="snapshot" type="application/json">__SNAPSHOT__</script>
<script>
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const $ = id => document.getElementById(id);
function render(d){
  const k = [["calls",d.calls],["ALLOW",d.decisions.ALLOW],["MONITOR",d.decisions.MONITOR],["STEP_UP",d.decisions.STEP_UP],
    ["BLOCK",d.decisions.BLOCK],["redactions",d.redactions],["runs",d.runs],["runs with signals",d.runs_with_signals],
    ["p50 ms",d.p50_ms ?? "n/a"],["p99 ms",d.p99_ms ?? "n/a"]];
  $("kpis").innerHTML = k.map(([n,v]) => `<div class="panel kpi"><b>${esc(v)}</b><span>${esc(n)}</span></div>`).join("");
  $("meta").textContent = `${d.records} records, policy ${d.snapshot ?? "n/a"}`;
  $("feed").innerHTML = d.feed.map(r => `<tr><td>${esc(r.seq)}</td><td>${esc(r.agent)}</td><td>${esc(r.tool)}<br><code>${esc(r.resource)}</code></td>
    <td><span class="d ${esc(r.decision)}">${esc(r.decision)}</span><br><code>${esc(r.execution_status)}</code></td>
    <td>${esc(r.risk_score)}</td><td>${esc(r.trust_score)}</td>
    <td class="reason"><details><summary>${esc((r.reason||"").slice(0,140))}</summary>
    <div>Policy: ${esc((r.policy_ids||[]).join(", "))}</div><div>Evidence: ${esc((r.evidence||[]).join("; ") || "none")}</div>
    <div>Remediation: ${esc(r.remediation || "none")}</div></details></td></tr>`).join("");
  $("agents").innerHTML = Object.entries(d.agents).map(([a,v]) => `<tr><td>${esc(a)}</td><td>${v.calls}</td><td>${v.MONITOR}</td>
    <td>${v.STEP_UP}</td><td>${v.BLOCK}</td></tr>`).join("");
  $("policies").innerHTML = d.top_policies.map(([p,n]) => `<tr><td><code>${esc(p)}</code></td><td>${n}</td></tr>`).join("");
  $("trust").innerHTML = d.lowest_trust_runs.map(r => `<tr><td><code>${esc(String(r.run).slice(0,18))}</code></td>
    <td>${esc(r.agent)}</td><td>${esc(r.trust)}</td></tr>`).join("") || "<tr><td class='note'>no runs yet</td></tr>";
  $("head").innerHTML = `<code>seq ${esc(d.head.seq)} key ${esc(d.head.kid)}<br>${esc(d.head.hash)}</code>`;
}
const snap = JSON.parse($("snapshot").textContent);
render(snap);
const live = location.protocol.startsWith("http");
async function poll(){ try { const r = await fetch("/soc/data", {credentials:"same-origin"}); if (r.ok) render(await r.json()); } catch(e){} }
if (live) { setInterval(poll, 2000); }
$("verify").onclick = async () => {
  if (!live) { $("verified").textContent = "static snapshot: run `audit verify` instead"; return; }
  $("verified").textContent = "verifying...";
  const r = await fetch("/soc/verify", {method:"POST", credentials:"same-origin"});
  const v = await r.json(); $("verified").textContent = `${v.ok ? "OK" : "FAIL"}: ${v.message} (${v.records} records)`;
};
</script></body></html>
"""


def render_page(summary: dict) -> str:
    """The page with a data snapshot embedded. `</` is escaped so record text cannot close the script element."""
    data = json.dumps(summary, default=str).replace("</", "<\\/").replace("<!--", "<\\!--")
    return PAGE.replace("__SNAPSHOT__", data)


def allowed(request) -> bool:
    """Loopback only, unless NEXUS_DASH_TOKEN is set. Then the token is required, as a bearer header or as the
    password of HTTP Basic auth, which a browser can ask for itself (needed when the broker runs in Docker)."""
    token = os.environ.get("NEXUS_DASH_TOKEN")
    if token:
        header = request.headers.get("authorization", "")
        scheme, _, value = header.partition(" ")
        given = value.strip()
        if scheme.lower() == "basic":
            try:
                given = base64.b64decode(given, validate=True).decode("utf-8").partition(":")[2]
            except (binascii.Error, UnicodeDecodeError, ValueError):
                return False
        elif scheme.lower() != "bearer":
            return False
        return hmac.compare_digest(given.encode(), token.encode())
    host = request.client.host if request.client else ""
    return host in ("127.0.0.1", "::1", "localhost")


def routes(log_path: str | Path) -> list:
    from starlette.responses import HTMLResponse, JSONResponse, Response
    from starlette.routing import Route

    from nexus_broker.audit.verify import verify_log

    headers = {
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
    }

    def denied() -> Response:
        if os.environ.get("NEXUS_DASH_TOKEN"):
            challenge = {**headers, "WWW-Authenticate": 'Basic realm="Nexus SOC", charset="UTF-8"'}
            return Response("authentication required", status_code=401, headers=challenge)
        return Response("forbidden", status_code=403, headers=headers)

    async def page(request):
        if not allowed(request):
            return denied()
        return HTMLResponse(render_page(summarize(tail_records(log_path))), headers=headers)

    async def data(request):
        if not allowed(request):
            return denied()
        return JSONResponse(summarize(tail_records(log_path)), headers=headers)

    async def verify(request):
        if not allowed(request):
            return denied()
        result = verify_log(Path(log_path))
        body = {"ok": result.ok, "message": result.message, "records": result.records}
        return JSONResponse(body, headers=headers)

    return [
        Route("/soc", page, methods=["GET"]),
        Route("/soc/data", data, methods=["GET"]),
        Route("/soc/verify", verify, methods=["POST"]),
    ]
