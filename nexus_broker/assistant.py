"""Forensic assistant: answers plain-English questions about an audit log without a model.

A question is compiled into slots (agent, decision, tool, run, seq, policy, OWASP/ATLAS code, time range, governance
flags) and one intent (why, story, summary, trust, governance, uncertainty, or a keyword search). The log is streamed
line by line, so memory stays flat and a hostile or damaged log cannot make it raise. Nothing from the log is ever
executed or evaluated. Every answer carries the plan it ran and how much of the log it read, and names what it
could not understand. Off the hot path: the broker never imports this module while deciding a call.
"""

import json
import re
from collections import Counter, deque
from datetime import datetime, timedelta
from pathlib import Path

MAX_LINE = 1 << 20  # a longer line is counted as malformed and skipped, never held in memory
MAX_QUESTION = 500
MAX_CITES = 20
VOCAB_CAP = 2000
DECISIONS = ("BLOCK", "STEP_UP", "MONITOR", "ALLOW")
GOV = ("config_reload", "catalogue_downgrade", "audit_gap", "torn_tail_recovered")
EPISTEMIC = ("audit_gap", "catalogue_downgrade", "torn_tail_recovered")
STARTERS = (
    "summary of decisions by agent",
    "why was the latest block blocked",
    "story of the latest run with signals",
    "lowest trust runs",
    "uncertain or unknown outcomes",
)
RECORD_KEYS = (
    "seq", "ts", "run_id", "call_id", "agent", "tool", "resource", "classification", "decision", "execution_status",
    "risk_score", "trust_score", "reason", "evidence", "remediation", "policy_ids", "signals", "uncertainty", "impact",
    "approval", "state_quality", "model", "taxonomy", "shadow_matches", "transforms_matched",
)  # fmt: skip

_SEQ = re.compile(r"(?:#\s*|\b(?:seq(?:uence)?|record)\s*#?\s*)(\d+)\b")
_CODE = re.compile(r"\b(llm\d{2}|asi\d{2}|aml\.t\d{4}(?:\.\d{3})?)\b")
_LAST = re.compile(r"\b(?:last|past)\s+(\d+)\s*(seconds?|secs?|minutes?|mins?|hours?|hrs?|days?|[smhd])\b")
_LAST1 = re.compile(r"\b(?:last|past)\s+(hour|minute|day)\b")
_AT = re.compile(r"\bat\s+(\d{1,2}:\d{2}(?::\d{2})?)\b")
_POLICY = re.compile(r"\b([a-z][a-z0-9_-]+(?:\.[a-z0-9_*-]+)+)")
_RUN = re.compile(r"\brun(?:[\s_-]*id)?\s*[:=#]?\s*([a-z0-9][\w-]{3,})")
_DECISION = re.compile(
    r"\b(block\w*|den(?:y|ied|ies)|step[\s_-]*up|stepped[\s_-]*up|monitor\w*|allow\w*|approv\w*"
    r"|ask(?:ed)?\s+(?:a\s+)?human|human\s+review)\b"
)
_FLAGS = {
    "config_reload": re.compile(r"\b(?:config(?:uration)?[\s_-]*)?reload\w*|\bconfig(?:uration)?\b"),
    "catalogue_downgrade": re.compile(r"\b(?:catalog(?:ue)?[\s_-]*)?downgrade\w*|\bcatalog(?:ue)?\b"),
    "audit_gap": re.compile(r"\b(?:audit[\s_-]*)?gaps?\b"),
    "torn_tail_recovered": re.compile(r"\btorn(?:[\s_-]*tail)?(?:[\s_-]*recover\w*)?|\brecover(?:y|ed)\b"),
}
_SHADOW = re.compile(r"\bshadow\w*")
_UNKNOWN = re.compile(
    r"\bdispatched[\s_-]*unknown\b|\bunknown\b|\buncertain\w*|\bincomplete\b|\bstate[\s_-]*quality\b|\bpartial\b|\bunsure\b"
)
_GOV_WORD = re.compile(r"\bgovernance\b")
_INTENTS = (
    ("why", re.compile(r"\bwhy\b|\bexplain\w*|\breasons?\b|\bhow come\b|\bwhat caused\b|\bevidence\b|\bremediat\w+")),
    ("story", re.compile(r"\bstory\b|\btrace\b|\btimeline\b|\bchronolog\w+|\bwhat happened\b|\bnarrative\b|\bwalk[\s-]*through\b")),
    ("trust", re.compile(r"\btrust\w*|\bviolations?\b|\blowest\b|\bleast\b|\bworst\b|\bscores?\b")),
    ("summary", re.compile(r"\bsummar\w+|\boverview\b|\bbreakdown\b|\bhow many\b|\bcounts?\b|\bstat(?:s|istics)\b|\btotals?\b")),
)  # fmt: skip
_STOP_TEXT = (
    "a an the and or of for to in on at by with from into about me my us we you it its is are was were be been am do does "
    "did done has have had show give tell list get find see what which who whom when where how all any some each every "
    "please can could would should this that these those there here as if then than so not no yes only also more most "
    "latest newest recent recently last past first oldest call calls record records event events run runs agent agents "
    "tool tools decision decisions policy policies signal signals outcome outcomes result results seq sequence audit log "
    "logs broker owasp mitre atlas code codes today now just and/or per"
)  # fmt: skip
_STOP = frozenset(_STOP_TEXT.split())
_UNSAFE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]"
)


def safe_text(text: str) -> str:
    """Escape ANSI sequences, control and bidi characters (fallback for redact.safe_terminal)."""
    return _UNSAFE.sub(lambda m: m.group(0).encode("unicode_escape").decode("ascii"), str(text))


# ----- reading the log -----


def _stream(path: Path, stats: dict):
    """Yield each record dict; count lines and malformed lines (bad JSON, not an object, over-long) in `stats`."""
    with path.open("rb") as f:
        while raw := f.readline(MAX_LINE):
            if len(raw) == MAX_LINE and not raw.endswith(b"\n"):
                while (rest := f.readline(MAX_LINE)) and not rest.endswith(b"\n"):
                    pass
                stats["total"] += 1
                stats["malformed"] += 1
                continue
            if not raw.strip():
                continue
            stats["total"] += 1
            try:
                rec = json.loads(raw)
            except (ValueError, RecursionError):  # UnicodeDecodeError is a ValueError
                rec = None
            if isinstance(rec, dict):
                yield rec
            else:
                stats["malformed"] += 1


def event_of(r: dict) -> str:
    tool = str(r.get("tool") or "")
    ev = str(r.get("event") or "")
    if tool.startswith("_broker.") and ev in ("", "tool_call"):
        return tool[8:]
    return ev or "tool_call"


def _strings(x) -> list[str]:
    if isinstance(x, str):
        return [x]
    if isinstance(x, dict):
        return [s for k, v in x.items() for s in (_strings(v) if isinstance(v, (list, dict)) else [f"{k}:{v}"])]
    if isinstance(x, (list, tuple)):
        return [s for i in x for s in _strings(i)]
    return [] if x is None else [str(x)]


def _clip(x, n: int = 160) -> str:
    s = " ".join(str(x if x is not None else "").split())
    return s if len(s) <= n else s[: n - 3] + "..."


def _text(r: dict, key: str) -> str:
    """A field as text; a record with the wrong type there simply has no value."""
    val = r.get(key)
    return val if isinstance(val, str) else ""


def _ids(r: dict) -> list[str]:
    ids = r.get("policy_ids")
    return [p for p in ids if isinstance(p, str)] if isinstance(ids, list) else []


def _unknown(r: dict) -> bool:
    return r.get("execution_status") == "dispatched_unknown" or r.get("state_quality") not in (None, "complete")


def _codes(r: dict) -> set[str]:
    return set(re.findall(r"LLM\d{2}|ASI\d{2}|AML\.T\d{4}(?:\.\d{3})?", " ".join(_strings(r.get("taxonomy"))).upper()))


def _scan(path: Path) -> dict:
    """Pass 1: what exists in the log (so agent, tool, policy and run names are matched, never hard-coded)."""
    v = {"agents": set(), "tools": set(), "policies": set(), "runs": set(), "gov": Counter(), "last_ts": None,
         "stats": {"total": 0, "malformed": 0}, "flagged_seq": None, "taxonomy": False}  # fmt: skip
    for r in _stream(path, v["stats"]):
        ev = event_of(r)
        if isinstance(r.get("ts"), str):
            v["last_ts"] = r["ts"]
        if ev in GOV:
            v["gov"][ev] += 1
        if ev != "tool_call":
            continue
        for key, val in (("agents", r.get("agent")), ("tools", r.get("tool")), ("runs", r.get("run_id"))):
            if val and isinstance(val, str) and len(v[key]) < VOCAB_CAP:
                v[key].add(val)
        for p in _ids(r):
            if isinstance(p, str) and len(v["policies"]) < VOCAB_CAP:
                v["policies"].add(p)
        v["taxonomy"] = v["taxonomy"] or bool(r.get("taxonomy"))
        if r.get("decision") in ("BLOCK", "STEP_UP") and isinstance(r.get("seq"), int):
            v["flagged_seq"] = r["seq"]
    return v


# ----- compiling the question -----


def _take(w: str, rx: re.Pattern) -> tuple[str, list]:
    hits: list = []

    def grab(m):
        hits.append(m)
        return " "

    return rx.sub(grab, w), hits


def _take_terms(w: str, terms) -> tuple[str, list[str]]:
    """Remove each known name found on word boundaries; longest first so `a_b` wins over `a`."""
    found = []
    for term in sorted(terms, key=len, reverse=True):
        for form in {term.lower(), term.lower().replace("_", " ")}:
            start = 0
            while len(form) >= 2 and (i := w.find(form, start)) >= 0:
                j = i + len(form)
                if (i == 0 or not (w[i - 1].isalnum() or w[i - 1] in "_.-#")) and (
                    j == len(w) or not (w[j].isalnum() or w[j] in "_-")
                ):
                    w = w[:i] + " " * len(form) + w[j:]
                    found.append(term)
                    break
                start = i + 1
    return w, found


def _compile(question: str, v: dict) -> dict:
    w, f = " " + question.lower() + " ", {}
    w, hits = _take(w, _SEQ)
    if hits:
        f["seq"] = sorted({int(m.group(1)) for m in hits})
    w, hits = _take(w, _CODE)
    if hits:
        f["code"] = [m.group(1).upper() for m in hits]
    secs = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    w, hits = _take(w, _LAST)
    w, hits1 = _take(w, _LAST1)
    if hits or hits1:
        n, unit = (int(hits[0].group(1)), hits[0].group(2)) if hits else (1, hits1[0].group(1))
        f["time"] = ("last", n * secs[unit[0]], f"last {n}{unit[0]} before the newest record")
    w, hits = _take(w, _AT)
    if hits:
        clock = hits[0].group(1)
        f["time"] = ("at", "0" + clock if clock[1] == ":" else clock, f"at {clock} UTC")
    w, found = _take_terms(w, v["policies"])
    w, hits = _take(w, _POLICY)
    pol = found + [m.group(1) for m in hits if not m.group(1).startswith(("e.g", "i.e"))]
    if pol:
        f["policy"] = pol
    w, found = _take_terms(w, v["runs"])
    exact, prefix = {r.lower() for r in found}, []
    for m in list(_RUN.finditer(w)):  # `run <id>`: a full id, a prefix of one, or something shaped like an id
        cand = m.group(1)
        if cand in {r.lower() for r in v["runs"]}:
            exact.add(cand)
        elif any(r.lower().startswith(cand) for r in v["runs"]) or re.search(r"\d", cand):
            prefix.append(cand)
        else:
            continue
        w = w[: m.start()] + " " * (m.end() - m.start()) + w[m.end() :]
    if exact or prefix:
        f["run"] = (exact, prefix)
    w, found = _take_terms(w, {t for t in v["tools"] if not t.startswith("_broker.")})
    if found:
        f["tool"] = {t.lower() for t in found}
    w, found = _take_terms(w, v["agents"] - {"broker"})
    if found:
        f["agent"] = {a.lower() for a in found}
    w, hits = _take(w, _DECISION)
    if hits:
        f["decision"] = {_decision(m.group(1)) for m in hits}
    events = []
    for name, rx in _FLAGS.items():
        w, hits = _take(w, rx)
        if hits:
            events.append(name)
    w, shadow = _take(w, _SHADOW)
    w, unknown = _take(w, _UNKNOWN)
    w, gov_word = _take(w, _GOV_WORD)
    named = []
    for name, rx in _INTENTS:
        w, hits = _take(w, rx)
        if hits:
            named.append(name)
    if shadow:
        f["shadow"] = True
    if unknown:
        f["unknown"] = True
    rest = [t.strip(".:-#") for t in re.findall(r"[a-z0-9_*#.:-]{2,}", w)]
    rest = list(dict.fromkeys(t for t in rest if len(t) > 1 and t not in _STOP))
    slots = {k for k in f if k != "unknown"}
    if (events or gov_word or shadow) and not (f.get("seq") or f.get("run")):
        intent = "governance"
    elif named:
        intent = named[0]
    elif unknown and not slots:
        intent = "uncertainty"
    elif slots or unknown:
        intent = "search"
    elif rest:
        intent = "keyword"
    else:
        intent = None
    if intent == "why" and not f.get("decision") and not f.get("seq"):
        f["decision"] = {"BLOCK", "STEP_UP"}
    return {
        "intent": intent,
        "f": f,
        "events": events,
        "events_wanted": bool(events or gov_word or not shadow),  # a bare shadow question lists only shadow matches
        "keywords": rest if intent == "keyword" else [],
        "ignored": [] if intent == "keyword" else rest,
    }


def _decision(word: str) -> str:
    if word.startswith(("block", "den")):
        return "BLOCK"
    if word.startswith("monitor"):
        return "MONITOR"
    return "ALLOW" if word.startswith("allow") else "STEP_UP"


def _filter_text(plan: dict) -> str:
    if plan.get("label"):
        return plan["label"]
    f, parts = plan["f"], []
    for key in ("agent", "decision", "tool", "run", "seq", "policy", "code", "time"):
        if key not in f:
            continue
        val = f[key]
        if key == "run":
            val = ",".join(sorted(val[0]) + [p + "*" for p in val[1]])
        elif key == "time":
            val = val[2]
        elif isinstance(val, (set, list)):
            val = "|".join(str(x) for x in (sorted(val) if isinstance(val, set) else val))
        parts.append(f"{key}={val}")
    parts += [flag for flag in ("shadow", "unknown") if f.get(flag)]
    parts += [f"event={e}" for e in plan["events"]] + [f"keyword={k}" for k in plan["keywords"]]
    return ", ".join(parts) or "none (all records)"


# ----- matching -----


def _cutoff(f: dict, v: dict) -> str | None:
    t = f.get("time")
    if not t or t[0] != "last":
        return None
    try:
        last = datetime.fromisoformat(str(v["last_ts"]))
    except ValueError:
        return "￿"  # no usable timestamps: the time filter matches nothing, and the answer says so
    return (last - timedelta(seconds=t[1])).strftime("%Y-%m-%dT%H:%M:%S.%f")[:23] + "Z"


def _time_ok(r: dict, f: dict, cutoff: str | None) -> bool:
    t = f.get("time")
    ts = r.get("ts")
    if not t:
        return True
    if not isinstance(ts, str):
        return False
    return ts >= cutoff if t[0] == "last" else ts[11 : 11 + len(t[1])] == t[1]


def _policy_ok(r: dict, pols: list[str]) -> bool:
    ids = [p.lower() for p in _ids(r)]
    return any(
        pid == p or pid.startswith(p.rstrip("*") if p.endswith("*") else p + ".")
        for p in map(str.lower, pols)
        for pid in ids
    )


def _match(r: dict, f: dict, cutoff: str | None) -> bool:
    if "seq" in f and _seq(r) not in f["seq"]:
        return False
    if "agent" in f and str(r.get("agent", "")).lower() not in f["agent"]:
        return False
    if "decision" in f and _text(r, "decision") not in f["decision"]:
        return False
    if "tool" in f and str(r.get("tool", "")).lower() not in f["tool"]:
        return False
    if "run" in f:
        run = _text(r, "run_id").lower()
        if run not in f["run"][0] and not any(run.startswith(p) for p in f["run"][1]):
            return False
    if "policy" in f and not _policy_ok(r, f["policy"]):
        return False
    if "code" in f and not any(c == t or t.startswith(c + ".") for c in f["code"] for t in _codes(r)):
        return False
    if f.get("shadow") and not r.get("shadow_matches"):
        return False
    if f.get("unknown") and not _unknown(r):
        return False
    return _time_ok(r, f, cutoff)


# ----- describing records -----


def _compact(r: dict) -> dict:
    out = {}
    for k in RECORD_KEYS:
        val = r.get(k)
        if isinstance(val, str):
            val = safe_text(_clip(val, 400))
        elif isinstance(val, list):
            val = [safe_text(_clip(x, 200)) if isinstance(x, str) else x for x in val[:10]]
        out[k] = val
    return out


def _brief(r: dict) -> str:
    return f"[seq #{r.get('seq')}] {r.get('decision')} {r.get('agent')} {r.get('tool')}: {_clip(r.get('reason'), 110)}"


def _explain(r: dict) -> str:
    out = [
        f"[seq #{r.get('seq')}] {r.get('decision')}: {r.get('agent')} called {r.get('tool')} on {_clip(r.get('resource'), 80)}"
    ]
    rows = (
        ("Why", _clip(r.get("reason"), 300)),
        ("Policy", ", ".join(_ids(r)) or "none"),
        ("Evidence", "; ".join(_clip(e, 200) for e in _strings(r.get("evidence"))[:6])),
        ("Transforms matched", ", ".join(_clip(t, 60) for t in _strings(r.get("transforms_matched"))[:8])),
        ("Taxonomy", ", ".join(_strings(r.get("taxonomy"))[:10])),
        ("Shadow matches", ", ".join(_clip(s, 60) for s in _strings(r.get("shadow_matches"))[:6])),
        ("Remediation", _clip(r.get("remediation"), 300)),
        ("Execution", str(r.get("execution_status") or "")),
        ("Uncertainty", "; ".join(u for u in _strings(r.get("uncertainty")) if u != "none")),
    )
    return "\n".join(out + [f"    {k}: {val}" for k, val in rows if val])


def _examples(v: dict) -> list[str]:
    out = list(STARTERS)
    if v["agents"] - {"broker"}:
        out.insert(1, f"summary for {min(v['agents'] - {'broker'})}")
    if v["flagged_seq"] is not None:
        out.insert(2, f"explain seq #{v['flagged_seq']}")
    if v["policies"]:
        out.insert(3, f"{min(v['policies'])} last 1h")
    out.append("governance events and audit gaps")
    return out[:8]


# ----- answering -----


def _gather(path: Path, plan: dict, v: dict) -> dict:
    """Pass 2: stream the log once more, keeping only what the chosen intent will show."""
    intent, f = plan["intent"], plan["f"]
    cutoff = _cutoff(f, v)
    cap = {"why": 3, "search": 10, "keyword": 10, "uncertainty": 10, "governance": 10}.get(intent, 5)
    kw = plan["keywords"]
    g = {"n": 0, "kept": deque(maxlen=cap), "dec": Counter(), "agents": {}, "pol": Counter(), "runs": {}, "flag": deque(maxlen=5),
         "gov": deque(maxlen=200), "story": [], "story_dropped": 0, "unk": [], "sq": [], "st": {"total": 0, "malformed": 0}}  # fmt: skip
    for r in _stream(path, g["st"]):
        ev = event_of(r)
        if ev in GOV:
            if intent in ("governance", "story") and _time_ok(r, f, cutoff):
                g["gov"].append(r)
            continue
        if ev != "tool_call" or not _match(r, f, cutoff):
            continue
        if intent == "governance" and not f.get("shadow"):
            continue
        if kw:
            blob = " ".join(str(r.get(k, "")) for k in ("agent", "tool", "resource", "reason", "decision")).lower()
            blob += (
                " "
                + " ".join(
                    _strings(r.get("policy_ids")) + _strings(r.get("signals")) + _strings(r.get("evidence"))
                ).lower()
            )
            if not all(k in blob for k in kw):
                continue
        g["n"] += 1
        dec, agent = _text(r, "decision") or "?", _text(r, "agent") or "?"
        g["dec"][dec] += 1
        row = g["agents"].setdefault(agent, Counter())
        row["calls"] += 1
        row[dec] += 1
        g["pol"].update(_ids(r))
        if dec in ("BLOCK", "STEP_UP"):
            g["flag"].append(r)
        if r.get("execution_status") == "dispatched_unknown":
            g["unk"].append(r.get("seq"))
        if r.get("state_quality") not in (None, "complete"):
            g["sq"].append((r.get("seq"), r.get("state_quality")))
        t = r.get("trust_score")
        run = g["runs"].setdefault(
            _text(r, "run_id") or "-", {"agent": agent, "calls": 0, "flagged": 0, "trust": None, "seq": None}
        )
        run["calls"] += 1
        run["flagged"] += dec in ("BLOCK", "STEP_UP")
        if isinstance(t, (int, float)) and (run["trust"] is None or t < run["trust"]):
            run["trust"], run["seq"] = t, r.get("seq")
        if len(g["runs"]) > 20000:
            g["runs"].pop(next(iter(g["runs"])))
        if intent == "story":
            if len(g["story"]) < 400:
                g["story"].append(r)
            else:
                g["story_dropped"] += 1
        else:
            g["kept"].append(r)
    return g


def _pick_run(path: Path, plan: dict, v: dict) -> str | None:
    """A story without a named run follows the newest matching run, preferring one with a signal."""
    f, cutoff = plan["f"], _cutoff(plan["f"], v)
    last = flagged = None
    for r in _stream(path, {"total": 0, "malformed": 0}):
        if event_of(r) == "tool_call" and _match(r, f, cutoff):
            last = _text(r, "run_id") or None
            if _text(r, "decision") != "ALLOW":
                flagged = last
    return flagged or last


def _seq(r: dict) -> int:
    return r["seq"] if isinstance(r.get("seq"), int) else -1


def _render(plan: dict, g: dict) -> tuple[list[str], list[int], dict]:
    """Answer lines, cited seq numbers and the records they cite, for the intent."""
    intent, lines, cites = plan["intent"], [], []
    dec = ", ".join(f"{d} {g['dec'].get(d, 0)}" for d in DECISIONS)
    recent = list(g["kept"])[::-1]
    if intent == "why":
        lines.append(f"{g['n']} matching call(s); explaining the {len(recent)} most recent.")
        lines += [_explain(r) for r in recent]
        cites = [_seq(r) for r in recent]
    elif intent == "summary":
        lines.append(f"{g['n']} call(s): {dec}.")
        for a, c in sorted(g["agents"].items())[:12]:
            lines.append(f"  {a}: {c['calls']} calls ({', '.join(f'{d} {c[d]}' for d in DECISIONS if c[d])})")
        if g["pol"]:
            lines.append("Policies that fired: " + ", ".join(f"{p} ({n})" for p, n in g["pol"].most_common(8)))
        flagged = list(g["flag"])[::-1]
        if flagged:
            lines.append("Most recent blocks and step-ups: " + " ".join(f"[seq #{_seq(r)}]" for r in flagged))
        cites = [_seq(r) for r in flagged]
    elif intent == "trust":
        scored = {k: r for k, r in g["runs"].items() if r["trust"] is not None}
        lowest = sorted(scored, key=lambda k: (scored[k]["trust"], -scored[k]["flagged"]))
        lines.append(
            f"Lowest run trust ({len(scored)} of {len(g['runs'])} run(s) have a score):"
            if scored
            else "No trust scores in the matched calls."
        )
        for k in lowest[:5]:
            r = scored[k]
            lines.append(
                f"  run {_clip(k, 24)} ({r['agent']}): trust {r['trust']} at [seq #{r['seq']}], {r['flagged']} flagged of {r['calls']} calls"
            )
            cites.append(r["seq"])
        worst = sorted(g["agents"].items(), key=lambda kv: -(kv[1]["BLOCK"] + kv[1]["STEP_UP"]))[:3]
        lines += [
            f"  agent {a}: {c['BLOCK']} blocked, {c['STEP_UP']} asked a human, of {c['calls']} calls"
            for a, c in worst
            if c["BLOCK"] + c["STEP_UP"]
        ]
    elif intent == "story":
        lines, cites = _story(g)
    elif intent == "governance":
        lines, cites = _governance(plan, g)
    elif intent == "uncertainty":
        lines.append(
            f"{len(g['unk'])} call(s) ended dispatched_unknown (the action may have happened); {len(g['sq'])} ran with incomplete run state."
        )
        lines += [_brief(r) + f"  [{r.get('execution_status')}, state {r.get('state_quality')}]" for r in recent]
        cites = [_seq(r) for r in recent]
    else:  # search and keyword
        lines.append(f"{g['n']} matching call(s): {dec}.")
        lines += [_brief(r) for r in recent]
        cites = [_seq(r) for r in recent]
    pool = {_seq(r): r for r in [*g["kept"], *g["flag"], *g["story"], *g["gov"]]}
    return lines, [c for c in dict.fromkeys(cites) if c >= 0], pool


def _story(g: dict) -> tuple[list[str], list[int]]:
    calls = g["story"]
    if not calls:
        return [], []
    lo, hi = _seq(calls[0]), _seq(calls[-1])
    rows = [
        (
            _seq(r),
            _brief(r) + ("  [outcome unknown]" if r.get("execution_status") == "dispatched_unknown" else ""),
            r.get("decision") != "ALLOW",
        )
        for r in calls
    ]
    rows += [
        (_seq(r), f"[seq #{_seq(r)}] broker event {event_of(r)}: {_clip(r.get('reason'), 110)}", True)
        for r in g["gov"]
        if lo <= _seq(r) <= hi
    ]
    rows.sort(key=lambda x: x[0])
    omitted = 0
    if len(rows) > 60:  # keep the head, the tail and every flagged step; say what was left out
        keep = {i for i, row in enumerate(rows) if row[2]} | set(range(15)) | set(range(len(rows) - 15, len(rows)))
        omitted, rows = len(rows) - len(keep), [row for i, row in enumerate(rows) if i in keep]
    lines = [
        f"Run {_clip(calls[0].get('run_id'), 40)} ({calls[0].get('agent')}): {len(calls)} call(s), seq #{lo} to #{hi}."
    ]
    lines += [f"  {row[1]}" for row in rows]
    if omitted:
        lines.append(f"  ... {omitted} routine call(s) left out of this view.")
    if g["story_dropped"]:
        lines.append(f"  ... {g['story_dropped']} later call(s) not read (story limit).")
    return lines, [row[0] for row in rows if row[2]][:MAX_CITES] or [lo]


def _governance(plan: dict, g: dict) -> tuple[list[str], list[int]]:
    events = [r for r in g["gov"] if event_of(r) in (plan["events"] or GOV)] if plan["events_wanted"] else []
    lines, cites = [], []
    if plan["f"].get("shadow"):
        lines.append(f"{g['n']} call(s) matched a shadow rule (observed, not enforced):")
        lines += [_brief(r) for r in list(g["kept"])[::-1]]
        cites += [_seq(r) for r in g["kept"]]
    counts = Counter(event_of(r) for r in events)
    if plan["events_wanted"]:
        lines.append(
            "Broker governance events: "
            + (", ".join(f"{k} {n}" for k, n in counts.items()) if counts else "none in the log.")
        )
    for r in events[-15:]:
        rejected = " (rejected)" if isinstance(r.get("reload"), dict) and r["reload"].get("ok") is False else ""
        lines.append(
            f"  [seq #{_seq(r)}] {str(r.get('ts'))[:19]} {event_of(r)}{rejected}: {_clip(r.get('reason'), 120)}"
        )
        cites.append(_seq(r))
    return lines, cites


def _seqs(items: list) -> str:
    return " ".join(f"[seq #{s}]" for s in items[:8]) + (" ..." if len(items) > 8 else "")


def _warnings(plan: dict, g: dict, v: dict, stats: dict) -> list[str]:
    """Epistemic warnings: what the answer cannot prove. They always surface, never only when asked."""
    out, intent = [], plan["intent"]
    if stats["malformed"]:
        out.append(f"{stats['malformed']} malformed line(s) were skipped; the answer may be incomplete.")
    if plan["ignored"]:
        out.append("Words I could not match to a filter were ignored: " + ", ".join(plan["ignored"]))
    if g["unk"]:
        out.append(
            f"{len(g['unk'])} matched call(s) ended dispatched_unknown: the action may have happened. {_seqs(g['unk'])}"
        )
    if g["sq"]:
        out.append(
            f"{len(g['sq'])} matched call(s) ran with state_quality not complete: a missing match proves nothing. {_seqs([s for s, _ in g['sq']])}"
        )
    if intent == "story" and g["story"]:
        lo, hi = _seq(g["story"][0]), _seq(g["story"][-1])
        out += [
            f"{event_of(r)} happened during this run [seq #{_seq(r)}]: treat gaps in the story with care."
            for r in g["gov"]
            if event_of(r) in EPISTEMIC and lo <= _seq(r) <= hi
        ]
    elif intent != "governance":
        out += [
            f"The log holds {v['gov'][n]} {n} event(s): records around them may be missing or changed."
            for n in EPISTEMIC
            if v["gov"][n]
        ]
    if "code" in plan["f"] and not v["taxonomy"]:
        out.append("No record in this log carries taxonomy tags, so the OWASP/ATLAS filter cannot match anything.")
    return out


def _result(
    question: str,
    plan: dict,
    stats: dict,
    answer: str,
    cites: list[int],
    warnings: list[str],
    v: dict,
    pool: dict,
    status: str,
) -> dict:
    cites = cites[:MAX_CITES]
    scope = {"scanned": stats["total"] - stats["malformed"], "total": stats["total"], "malformed": stats["malformed"]}
    scope["text"] = (
        f"Scanned {scope['scanned']:,}/{scope['total']:,} records ({scope['malformed']:,} malformed skipped)"
    )
    text = safe_text(f"Intent: {plan['intent'] or 'none'} | Filter: {_filter_text(plan)}")
    cited = ", ".join([f"seq #{cites[0]}"] + [f"#{c}" for c in cites[1:]]) if cites else "none"
    return {
        "question": safe_text(question), "status": status, "answer": safe_text(answer),
        "plan": {"intent": plan["intent"], "filter": safe_text(_filter_text(plan)), "ignored": plan["ignored"], "text": text},
        "scope": scope, "citations": cites, "warnings": [safe_text(w) for w in warnings], "examples": [safe_text(x) for x in _examples(v)],
        "line": f"{text} | {scope['text']} | Citations: [{cited}]",
        "cited_records": {str(s): _compact(pool[s]) for s in cites if s in pool},
    }  # fmt: skip


def ask(log_path: str | Path, question: str) -> dict:
    """Answer one question about an audit log. Always returns a structured dict and never raises."""
    question = str(question or "")
    note = [f"The question was cut to {MAX_QUESTION} characters."] if len(question) > MAX_QUESTION else []
    question = question[:MAX_QUESTION]
    blank = {"intent": None, "f": {}, "events": [], "events_wanted": True, "keywords": [], "ignored": []}
    empty = {"agents": set(), "tools": set(), "policies": set(), "runs": set(), "gov": Counter(), "flagged_seq": None}
    stats = {"total": 0, "malformed": 0}
    try:
        return _ask(Path(log_path), question, note)
    except OSError as e:
        return _result(
            question,
            blank,
            stats,
            f"I could not read the log: {e.strerror or type(e).__name__}.",
            [],
            note,
            empty,
            {},
            "error",
        )
    except Exception as e:  # noqa: BLE001  (an assistant answers with an error; it must not crash the dashboard)
        return _result(
            question,
            blank,
            stats,
            f"The assistant failed on this log ({type(e).__name__}).",
            [],
            note,
            empty,
            {},
            "error",
        )


def _ask(path: Path, question: str, note: list[str]) -> dict:
    v = _scan(path)
    plan, stats = _compile(question, v), v["stats"]
    if plan["intent"] is None:
        text = "Ask about decisions, agents, runs, policies, trust, governance or unknown outcomes. Try one of the examples."
        return _result(question, plan, stats, text, [], note, v, {}, "unrecognised")
    if plan["intent"] == "story" and "run" not in plan["f"]:
        label = (
            "newest run, preferring one with a signal" if not plan["f"] else f"newest run matching {_filter_text(plan)}"
        )
        if picked := _pick_run(path, plan, v):
            plan["f"], plan["label"] = {"run": ({picked.lower()}, [])}, f"run={picked} ({label})"
    g = _gather(path, plan, v)
    lines, cites, pool = _render(plan, g)
    warnings = note + _warnings(plan, g, v, stats)
    if not g["n"] and plan["intent"] != "governance":
        if plan["intent"] == "keyword":
            words = ", ".join(f"'{t}'" for t in plan["keywords"])
            text = f"Unrecognised: {words}. They are not an agent, tool, run, policy or decision in this log, and no call contains them."
            return _result(question, plan, stats, text, [], warnings, v, {}, "unrecognised")
        if plan["intent"] == "uncertainty":
            text = "No call ended dispatched_unknown or ran with incomplete run state in the records scanned."
            return _result(question, plan, stats, text, [], warnings, v, {}, "ok")
        known = ", ".join(sorted(v["agents"] - {"broker"})[:8]) or "none"
        text = f"No calls match this filter. Agents in this log: {known}. Loosen the filter or try an example."
        return _result(question, plan, stats, text, [], warnings, v, {}, "no_match")
    return _result(question, plan, stats, "\n".join(lines), cites, warnings, v, pool, "ok")
