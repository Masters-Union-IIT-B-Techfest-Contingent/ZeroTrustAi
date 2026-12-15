"""SOC dashboard (DESIGN 8.1, G5 bonus): a read-only page at /soc on the broker's port, fed from the tail of the
signed audit log. It shows what the broker observed; it has no ground truth about which runs were attacks.

POST /soc/ask answers plain-English questions about the log (nexus_broker.assistant) with the same access rule.
Disk and crypto work runs in threads, two at a time, so polling the page cannot starve the /mcp endpoint.

Access: loopback clients only, unless NEXUS_DASH_TOKEN is set, in which case `Authorization: Bearer <token>` is
required, as a bearer header or as the
HTTP Basic password (never a key in the URL). Everything shown is escaped: audit records contain attacker-written text.

    python -m nexus_broker dashboard audit/audit.jsonl --out soc.html    # static snapshot, same page
"""

import asyncio
import base64
import binascii
import hmac
import json
import os
from collections import Counter, defaultdict
from pathlib import Path

from nexus_broker import assistant

TAIL_RECORDS = 5000
TAIL_BYTES = 16 * 1024 * 1024
FEED = 200
GOVERNANCE_FEED = 30
MAX_ASK_BODY = 4096
HEAVY_JOBS = 2  # disk and crypto work in flight at once, so polling can never starve /mcp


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
    feed = [{k: r.get(k) for k in assistant.RECORD_KEYS} for r in calls[-FEED:]][::-1]
    trust_series: dict[str, list] = defaultdict(list)
    for r in calls:
        if r.get("trust_score") is not None:
            trust_series[r.get("run_id") or "-"].append(r["trust_score"])
    last = records[-1] if records else {}
    governance = [
        {
            "seq": r.get("seq"),
            "ts": r.get("ts"),
            "event": assistant.event_of(r),
            "reason": str(r.get("reason") or "")[:200],
        }
        for r in records
        if assistant.event_of(r) in assistant.GOV
    ]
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
        "trust_series": {
            r["run"]: trust_series[r["run"]][-24:]
            for r in sorted((r for r in runs.values() if "trust" in r), key=lambda r: r["trust"])[:10]
        },
        "approvals": sum(1 for r in calls if (r.get("approval") or {}).get("queried")),
        "unknown_outcomes": sum(1 for r in calls if r.get("execution_status") == "dispatched_unknown"),
        "timeline": [r.get("decision") for r in calls[-90:]],
        "feed": feed,
        "head": {"seq": last.get("seq"), "hash": last.get("hash"), "kid": last.get("kid")},
        "snapshot": last.get("snapshot_version"),
        "governance": governance[-GOVERNANCE_FEED:][::-1],
        "starters": list(assistant.STARTERS),
    }


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Nexus SOC</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root{color-scheme:light;--ground:#f4eee0;--panel:#fffcf4;--sunk:#f8f3e6;--line:#e4dac3;--ink:#231f19;--soft:#5d564a;--faint:#90866f;--accent:#1f4d3a;
--dot:rgba(110,86,40,.11);--ALLOW:#2d6b45;--ALLOWt:#e3ecda;--MONITOR:#8d6208;--MONITORt:#f7e9c4;--STEP_UP:#2e5775;--STEP_UPt:#dfe8ec;
--BLOCK:#a93722;--BLOCKt:#f6ded3;--shadow:0 1px 2px rgba(70,52,20,.07),0 10px 24px -18px rgba(70,52,20,.30);--serif:"Sitka Display","Sitka Heading","Iowan Old Style","Palatino Linotype",Georgia,serif;
--ease:cubic-bezier(.22,.8,.24,1)}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;color:var(--ink);font:14px/1.5 "Segoe UI Variable Text","Segoe UI",-apple-system,Inter,Roboto,sans-serif;
background:radial-gradient(circle,var(--dot) 1px,transparent 1.4px) 0 0/18px 18px,var(--ground);background-attachment:fixed}
body.embedded{background:transparent;min-height:0}
h1{font-family:var(--serif);font-size:23px;margin:0;font-weight:700}h2{font-family:var(--serif);font-size:17px;margin:0 0 12px;font-weight:700}
code{font-family:"Cascadia Mono",Consolas,ui-monospace,monospace;font-size:12px}
header{display:flex;gap:14px;align-items:center;flex-wrap:wrap;max-width:1296px;margin:20px auto 0;padding:16px 22px;background:var(--panel);
border:1px solid var(--line);border-radius:18px;box-shadow:var(--shadow)}
header h1::before{content:"";display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--ALLOW);margin-right:11px;vertical-align:2px;
box-shadow:0 0 0 4px var(--ALLOWt);animation:pulse 2.4s ease-in-out infinite}
@keyframes pulse{50%{box-shadow:0 0 0 8px transparent}}
header .note:last-child{margin-left:auto}
.note{color:var(--soft);font-size:12.5px}
main{padding:16px 0 28px;display:grid;gap:16px;grid-template-columns:minmax(0,1fr) 340px;max-width:1296px;margin:0 auto}
body:not(.embedded) header,body:not(.embedded) main{width:calc(100% - 48px)}
body.embedded header{margin-top:0}
body.embedded main{padding-bottom:8px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:18px;padding:18px 20px;box-shadow:var(--shadow);min-width:0}
.wide{grid-column:1/-1;min-width:0}
.counts{display:grid;grid-template-columns:repeat(20,minmax(0,1fr));gap:12px}
.count{grid-column:span 4;border:1px solid var(--line);background:var(--panel);border-radius:16px;padding:12px 18px;text-align:left;font:inherit;color:inherit;box-shadow:var(--shadow)}
.count:nth-child(-n+4){grid-column:span 5}
.count b{display:block;font-family:var(--serif);font-size:26px;line-height:1.3;font-weight:700;font-variant-numeric:tabular-nums;letter-spacing:-.024em;white-space:nowrap}
.count span{color:var(--soft);font-size:12.5px;font-weight:550}
button.count{cursor:pointer;position:relative;overflow:hidden;transition:transform .2s var(--ease),border-color .2s}
button.count:hover{transform:translateY(-2px);border-color:var(--tone)}
button.count::before{content:"";position:absolute;left:0;top:0;bottom:0;width:4px;background:var(--tone)}
button.count b{color:var(--tone);font-size:34px}
button.count[aria-pressed="true"]{border-color:var(--tone);background:var(--tint)}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.ALLOW{--tone:var(--ALLOW);--tint:var(--ALLOWt)}.MONITOR{--tone:var(--MONITOR);--tint:var(--MONITORt)}
.STEP_UP{--tone:var(--STEP_UP);--tint:var(--STEP_UPt)}.BLOCK{--tone:var(--BLOCK);--tint:var(--BLOCKt)}
.strip{display:flex;gap:3px;height:62px;margin-top:12px;align-items:flex-end;padding:12px 18px;background:var(--panel);border:1px solid var(--line);border-radius:16px;box-shadow:var(--shadow)}
.strip i{flex:1;max-width:16px;border-radius:3px;background:var(--tone);transform-origin:bottom}
.strip i.ALLOW{height:35%;opacity:.5}.strip i.MONITOR{height:55%}.strip i.STEP_UP{height:78%}.strip i.BLOCK{height:100%}
.tools{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:10px;align-items:center}
input,select{font:inherit;color:inherit;background:var(--sunk);border:1px solid var(--line);border-radius:10px;padding:8px 12px}
input{flex:1;min-width:180px}
.scroll{max-height:620px;overflow:auto;scrollbar-width:thin}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:10px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--faint);font-weight:600;font-size:12px;position:sticky;top:0;background:var(--panel);z-index:1}
tr.row{cursor:pointer;transition:background .18s}tr.row:hover{background:var(--sunk)}
.badge{display:inline-block;font-weight:700;font-size:11.5px;border-radius:99px;padding:3px 10px;background:var(--tint);color:var(--tone);white-space:nowrap}
.detail td{background:var(--sunk)}
dl{display:grid;grid-template-columns:110px minmax(0,1fr);gap:6px 12px;margin:0}dt{color:var(--faint)}dd{margin:0;word-break:break-word}
.bar{display:flex;height:8px;border-radius:99px;overflow:hidden;background:var(--sunk);margin-top:5px}
.bar i{background:var(--tone)}
.agent{margin-bottom:12px}.agent:last-child{margin-bottom:0}.agent div{display:flex;justify-content:space-between}
.stack{display:grid;gap:16px;align-content:start;min-width:0}
.run{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:7px 0;border-bottom:1px solid var(--line)}
.run:last-child{border-bottom:0}
.run b{font-variant-numeric:tabular-nums;min-width:30px;text-align:right}
button.act{font:inherit;cursor:pointer;background:var(--accent);color:#fbf6e9;border:0;border-radius:10px;padding:9px 16px;font-weight:600}
.empty{color:var(--soft);padding:26px 0;text-align:center}
[hidden]{display:none!important}
.ask{display:flex;gap:10px;flex-wrap:wrap}.ask input{flex:1;min-width:220px}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
button.chip{font:inherit;font-size:12.5px;cursor:pointer;background:var(--sunk);color:var(--ink);border:1px solid var(--line);border-radius:99px;padding:5px 12px;transition:border-color .2s}
button.chip:hover{border-color:var(--accent)}
pre.ans{white-space:pre-wrap;word-break:break-word;font:12.5px/1.55 "Cascadia Mono",Consolas,ui-monospace,monospace;background:var(--sunk);border:1px solid var(--line);border-radius:12px;padding:12px 14px;margin:12px 0 8px}
a.cite{color:var(--accent);font-weight:600;text-decoration:underline;cursor:pointer}
.warn{color:var(--MONITOR);background:var(--MONITORt);border-radius:10px;padding:6px 10px;margin:6px 0;font-size:12.5px}
#cdrawer dl{margin-top:12px}
body.enter .count,body.enter .panel,body.enter header{animation:rise .55s var(--ease) both}
body.enter .count:nth-child(2){animation-delay:.04s}body.enter .count:nth-child(3){animation-delay:.08s}body.enter .count:nth-child(4){animation-delay:.12s}
body.enter .count:nth-child(n+5){animation-delay:.18s}body.enter main .panel{animation-delay:.22s}
body.enter .strip i{animation:up .6s var(--ease) both}
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
@keyframes up{from{transform:scaleY(0)}}
@media(max-width:1050px){main{grid-template-columns:1fr}.count,.count:nth-child(-n+4){grid-column:span 10}}
@media(max-width:700px){.hide{display:none}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
</style></head><body>
<header><h1>Nexus security operations</h1><span class="note" id="meta"></span>
<span class="note">What the broker observed. A run with signals is not proven to be an attack.</span></header>
<main>
<section class="wide"><div class="counts" id="counts"></div><div class="strip" id="strip" aria-label="Recent decisions, oldest first"></div></section>
<section class="panel wide" id="askpanel"><h2>Ask the log</h2>
<form class="ask" id="askform" autocomplete="off"><input id="askq" type="text" maxlength="500" placeholder="Ask about decisions, runs, policies, trust or governance" aria-label="Question about the audit log">
<button class="act" id="askgo" type="submit">Ask</button></form>
<p class="note" id="askhint" hidden></p>
<div class="chips" id="chips"></div>
<div id="ans" aria-live="polite"></div><div id="cdrawer"></div></section>
<section class="panel"><h2>Agent actions, newest first</h2>
<div class="tools"><input id="q" type="search" placeholder="Search tool, resource, reason or policy" aria-label="Search">
<select id="who" aria-label="Agent"><option value="">All agents</option></select></div>
<div class="scroll"><table><thead><tr><th class="hide">Seq</th><th>Agent and tool</th><th>Decision</th><th class="hide">Risk</th><th class="hide">Trust</th><th>Why</th></tr></thead>
<tbody id="feed"></tbody></table></div></section>
<aside class="stack">
<section class="panel"><h2>Trust by run, lowest first</h2><div id="trust"></div></section>
<section class="panel"><h2>Broker governance</h2><div id="gov"></div></section>
<section class="panel"><h2>Agents</h2><div id="agents"></div></section>
<section class="panel"><h2>Policies that fired</h2><table><tbody id="policies"></tbody></table></section>
<section class="panel"><h2>Audit chain</h2><p><code id="head"></code></p><button class="act" id="verify">Verify now</button> <span id="verified" class="note"></span></section>
</aside>
</main>
<script id="snapshot" type="application/json">__SNAPSHOT__</script>
<script>
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const $ = id => document.getElementById(id);
const NAMES = {ALLOW:"Allow",MONITOR:"Monitor",STEP_UP:"Ask a human",BLOCK:"Block"};
let data, only = "", open = null;
function spark(v){
  if (!v || v.length < 2) return "";
  const pts = v.map((t,i) => `${(i/(v.length-1)*96+2).toFixed(1)},${(24-t/100*20).toFixed(1)}`).join(" ");
  return `<svg width="100" height="28" viewBox="0 0 100 28" aria-hidden="true"><polyline points="${pts}" fill="none" stroke="var(--accent)" stroke-width="1.8"/></svg>`;
}
const flat = x => x == null ? "" : [].concat(x).map(v => typeof v === "string" ? v : JSON.stringify(v)).join("; ");
function tags(t){
  const names = {owasp_llm:"OWASP LLM", owasp_agentic:"OWASP Agentic", mitre_atlas:"MITRE ATLAS"};
  if (t && typeof t === "object" && !Array.isArray(t)) return Object.entries(t).map(([k,v]) => `${esc(names[k] || k)}: ${esc(flat(v))}`).join("; ");
  return esc(flat(t));
}
function detailDl(r){
  const approval = r.approval ? (r.approval.approved ? "asked, approved" : "asked, denied") : "not asked";
  return `<dl><dt>Reason</dt><dd>${esc(r.reason)}</dd>
      <dt>Policy</dt><dd><code>${esc((r.policy_ids||[]).join(", ") || "none")}</code></dd>
      ${r.taxonomy ? `<dt>OWASP / ATLAS</dt><dd>${tags(r.taxonomy)}</dd>` : ""}
      <dt>Evidence</dt><dd>${esc((r.evidence||[]).join("; ") || "none")}</dd>
      ${r.transforms_matched && r.transforms_matched.length ? `<dt>Transforms</dt><dd>${esc(flat(r.transforms_matched))}</dd>` : ""}
      ${r.shadow_matches && r.shadow_matches.length ? `<dt>Shadow rules</dt><dd>${esc(flat(r.shadow_matches))}</dd>` : ""}
      <dt>Remediation</dt><dd>${esc(r.remediation || "none needed")}</dd>
      <dt>Execution</dt><dd>${esc(String(r.execution_status).replace(/_/g," "))}; reviewer ${approval}</dd>
      <dt>Uncertainty</dt><dd>${esc((r.uncertainty||[]).join("; "))}</dd>
      <dt>Run</dt><dd><code>${esc(r.run_id)}</code></dd></dl>`;
}
function rows(){
  const q = $("q").value.toLowerCase(), who = $("who").value;
  const list = data.feed.filter(r => (!only || r.decision === only) && (!who || r.agent === who) &&
    (!q || [r.tool, r.resource, r.reason, (r.policy_ids||[]).join(" ")].join(" ").toLowerCase().includes(q)));
  $("feed").innerHTML = list.map(r => {
    const row = `<tr class="row" tabindex="0" data-seq="${esc(r.seq)}" aria-expanded="${open === r.seq}"><td class="hide">${esc(r.seq)}</td>
      <td><b>${esc(r.agent)}</b> ${esc(r.tool)}<br><code class="note">${esc(r.resource)}</code></td>
      <td><span class="badge ${esc(r.decision)}">${NAMES[r.decision] || esc(r.decision)}</span></td>
      <td class="hide">${r.risk_score == null ? "" : Math.round(r.risk_score)}</td><td class="hide">${esc(r.trust_score)}</td>
      <td>${esc((r.reason||"").replace(/\\s*\\[(run trust|risk) \\d+\\/100\\]/g,"").slice(0,110))}</td></tr>`;
    if (open !== r.seq) return row;
    return row + `<tr class="detail"><td colspan="6">${detailDl(r)}</td></tr>`;
  }).join("") || `<tr><td colspan="6" class="empty">${data.calls ? "Nothing matches. Clear the search or the filter." : "No calls yet. Send an agent through the broker."}</td></tr>`;
}
function render(d){
  data = d;
  $("counts").innerHTML = ["BLOCK","STEP_UP","MONITOR","ALLOW"].map(k =>
    `<button class="count ${k}" data-only="${k}" aria-pressed="${only === k}"><b>${d.decisions[k]}</b><span>${NAMES[k]}</span></button>`).join("") +
    [["Approvals asked", d.approvals], ["Unknown outcomes", d.unknown_outcomes], ["Outputs cleaned", d.redactions],
     ["Runs with signals", `${d.runs_with_signals} of ${d.runs}`], ["Latency p50 / p99, ms", `${d.p50_ms ?? "n/a"} / ${d.p99_ms ?? "n/a"}`]]
    .map(([n,v]) => `<div class="count"><b>${esc(v)}</b><span>${n}</span></div>`).join("");
  $("strip").innerHTML = (d.timeline || []).map(x => `<i class="${esc(x)}" title="${NAMES[x] || ""}"></i>`).join("");
  $("meta").textContent = `${d.records} records, ${d.calls} calls, policy ${d.snapshot ?? "n/a"}`;
  const chosen = $("who").value;
  $("who").innerHTML = '<option value="">All agents</option>' + Object.keys(d.agents).map(a => `<option>${esc(a)}</option>`).join("");
  $("who").value = chosen;
  $("agents").innerHTML = Object.entries(d.agents).map(([a,v]) => `<div class="agent"><div><b>${esc(a)}</b><span class="note">${v.calls} calls, ${v.BLOCK} blocked</span></div>
    <div class="bar">${["ALLOW","MONITOR","STEP_UP","BLOCK"].map(k => `<i class="${k}" style="width:${100*v[k]/v.calls}%"></i>`).join("")}</div></div>`).join("") || '<p class="note">No agents yet.</p>';
  $("policies").innerHTML = d.top_policies.map(([p,n]) => `<tr><td><code>${esc(p)}</code></td><td>${n}</td></tr>`).join("") || '<tr><td class="note">Nothing yet.</td></tr>';
  $("trust").innerHTML = d.lowest_trust_runs.slice(0,6).map(r => `<div class="run"><span><code>${esc(String(r.run).slice(0,10))}</code><br><span class="note">${esc(r.agent)}, ${r.calls} calls</span></span>
    ${spark((d.trust_series || {})[r.run])}<b>${esc(r.trust)}</b></div>`).join("") || '<p class="note">No runs yet.</p>';
  $("gov").innerHTML = (d.governance || []).map(g => `<div class="run"><span><b>${esc(String(g.event).replace(/_/g," "))}</b><br><span class="note">${esc(g.reason)}</span></span><code>seq ${esc(g.seq)}</code></div>`).join("")
    || '<p class="note">No governance events in the recent window.</p>';
  $("head").textContent =`seq ${d.head.seq ?? "n/a"}, key ${d.head.kid ?? "n/a"}, ${String(d.head.hash ?? "").slice(0,24)}`;
  rows();
}
document.addEventListener("click", e => {
  const c = e.target.closest("[data-only]");
  if (c) { only = only === c.dataset.only ? "" : c.dataset.only; render(data); return; }
  const r = e.target.closest("tr.row");
  if (r) { open = open === Number(r.dataset.seq) ? null : Number(r.dataset.seq); rows(); }
});
document.addEventListener("keydown", e => { if (e.key === "Enter" && e.target.matches("tr.row")) e.target.click(); });
$("q").oninput = rows; $("who").onchange = rows;
if (window.self !== window.top) document.body.classList.add("embedded");
document.body.classList.add("enter"); setTimeout(() => document.body.classList.remove("enter"), 1400);
render(JSON.parse($("snapshot").textContent));
const live = location.protocol.startsWith("http");
let last = "";
async function poll(){
  try { const r = await fetch("/soc/data", {credentials:"same-origin"});
    if (r.ok) { const t = await r.text(); if (t !== last) { last = t; render(JSON.parse(t)); } } } catch(e){}
}
if (live) setInterval(poll, 2000);
$("verify").onclick = async () => {
  if (!live) { $("verified").textContent = "Static snapshot: run the audit verify command."; return; }
  $("verified").textContent = "Verifying";
  try { const r = await fetch("/soc/verify", {method:"POST", credentials:"same-origin"});
    const v = await r.json(); $("verified").textContent = `${v.ok ? "Intact" : "Broken"}: ${v.message} (${v.records} records)`; }
  catch(e) { $("verified").textContent = "Use the audit verify command for this log."; }
};
// Ask the log: text from the answer is escaped first, then only [seq #N] markers (digits) become links.
let cited = {};
const rich = t => esc(t).replace(/\\[seq #([0-9]+)\\]/g, (m, n) => `<a href="#" class="cite" data-seq="${n}">[seq #${n}]</a>`);
const chips = list => list.map(x => `<button class="chip" type="button" data-q="${esc(x)}">${esc(x)}</button>`).join("");
function showAnswer(a){
  cited = a.cited_records || {};
  const links = (a.citations || []).map(n => `<a href="#" class="cite" data-seq="${esc(n)}">#${esc(n)}</a>`).join(", ") || "none";
  $("ans").innerHTML = `<pre class="ans">${rich(a.answer)}</pre><p class="note">${esc(a.plan.text)} | ${esc(a.scope.text)} | Citations: ${links}</p>`
    + (a.warnings || []).map(w => `<div class="warn">${rich(w)}</div>`).join("")
    + (a.status === "ok" ? "" : `<p class="note">Try one of these:</p><div class="chips">${chips(a.examples || [])}</div>`);
  $("cdrawer").innerHTML = "";
}
async function ask(q){
  q = q.trim(); if (!q) return;
  $("askgo").disabled = true; $("ans").innerHTML = '<p class="note">Reading the log</p>';
  try { const r = await fetch("/soc/ask", {method:"POST", credentials:"same-origin", headers:{"Content-Type":"application/json"}, body:JSON.stringify({q})});
    if (!r.ok) throw new Error(r.status);
    showAnswer(await r.json()); }
  catch(e) { $("ans").innerHTML = '<p class="note">That question could not be answered here. Use the audit ask command for this log.</p>'; }
  $("askgo").disabled = false;
}
function openCite(seq){
  open = seq; rows();
  const el = document.querySelector(`tr.row[data-seq="${seq}"]`);
  if (el) { $("cdrawer").innerHTML = ""; el.scrollIntoView({block:"center"}); return; }
  open = null; rows();
  const r = cited[String(seq)];
  $("cdrawer").innerHTML = r ? `<h2>Record seq ${esc(seq)}</h2>${detailDl(r)}` : '<p class="note">That record is not in the recent window of this page.</p>';
}
$("chips").innerHTML = chips(data.starters || []);
if (live) {
  $("askform").onsubmit = e => { e.preventDefault(); ask($("askq").value); };
  document.addEventListener("click", e => {
    const c = e.target.closest("button.chip");
    if (c) { $("askq").value = c.dataset.q; ask(c.dataset.q); return; }
    const a = e.target.closest("a.cite");
    if (a) { e.preventDefault(); openCite(Number(a.dataset.seq)); }
  });
} else {
  $("askform").hidden = true; $("chips").hidden = true; $("askhint").hidden = false;
  $("askhint").textContent = "Questions are answered on the live /soc page. For this snapshot, run: nexus_broker audit ask <log> 'your question'";
}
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

    gate = asyncio.Semaphore(HEAVY_JOBS)

    async def offload(fn, *args):
        """Run blocking disk or crypto work in a thread, at most HEAVY_JOBS at a time."""
        async with gate:
            return await asyncio.to_thread(fn, *args)

    def snapshot() -> dict:
        return summarize(tail_records(log_path))

    async def page(request):
        if not allowed(request):
            return denied()
        return HTMLResponse(await offload(lambda: render_page(snapshot())), headers=headers)

    async def data(request):
        if not allowed(request):
            return denied()
        return JSONResponse(await offload(snapshot), headers=headers)

    async def verify(request):
        if not allowed(request):
            return denied()
        result = await offload(verify_log, Path(log_path))
        body = {"ok": result.ok, "message": result.message, "records": result.records}
        return JSONResponse(body, headers=headers)

    async def ask(request):
        if not allowed(request):
            return denied()
        # A JSON content type cannot be sent by another site's page without a CORS preflight.
        if "application/json" not in request.headers.get("content-type", "").lower():
            return JSONResponse({"error": "send application/json"}, status_code=415, headers=headers)
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_ASK_BODY:
                return JSONResponse({"error": "question too long"}, status_code=413, headers=headers)
        try:
            question = json.loads(body)["q"]
        except (ValueError, KeyError, TypeError):
            question = None
        if not isinstance(question, str) or not question.strip():
            return JSONResponse({"error": 'send {"q": "<question>"}'}, status_code=400, headers=headers)
        return JSONResponse(await offload(assistant.ask, log_path, question), headers=headers)

    return [
        Route("/soc", page, methods=["GET"]),
        Route("/soc/data", data, methods=["GET"]),
        Route("/soc/verify", verify, methods=["POST"]),
        Route("/soc/ask", ask, methods=["POST"]),
    ]
