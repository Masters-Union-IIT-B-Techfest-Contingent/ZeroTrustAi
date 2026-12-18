"""Forensic assistant (spec F): slots, intents, the echoed plan and scope, warnings, the CLI and /soc/ask."""

import ast
import asyncio
import json
import re
import threading
import time
from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner
from starlette.applications import Starlette
from starlette.testclient import TestClient

from nexus_broker import assistant, dashboard
from nexus_broker.audit.log import AuditLog
from nexus_broker.cli import main

ROOT = Path(__file__).resolve().parent.parent


def _call(log, agent, tool, decision, run, **extra):
    record = {
        "event": "tool_call", "run_id": run, "agent": agent, "tool": tool, "decision": decision,
        "reason": extra.pop("reason", "routine"), "policy_ids": extra.pop("policy_ids", []),
        "trust_score": extra.pop("trust_score", 100), "execution_status": extra.pop("execution_status", "succeeded"),
        "state_quality": extra.pop("state_quality", "complete"), "resource": extra.pop("resource", "res://item"),
        "evidence": extra.pop("evidence", []), "remediation": extra.pop("remediation", ""), **extra,
    }  # fmt: skip
    return log.append(record)


@pytest.fixture
def audit_path(tmp_path):
    """seq 0 log_start, 1-3 quokka/narwhal calls, 4-7 governance events, 8 a late call."""
    log = AuditLog(tmp_path / "audit.jsonl", "test-token")
    _call(log, "quokka", "read_file", "ALLOW", "run-aaa1")
    _call(
        log, "quokka", "send_mail", "BLOCK", "run-aaa1", policy_ids=["egress.ssrf"], trust_score=60,
        reason="request to an internal address", evidence=["host resolves to a loopback range"],
        remediation="send the message without the link", transforms_matched=["base64"],
        taxonomy={"owasp_llm": ["LLM06"], "owasp_agentic": ["ASI02"], "mitre_atlas": ["AML.T0048"]},
        shadow_matches=["shadow.extra-rule"], call_id="c-2",
    )  # fmt: skip
    _call(
        log, "narwhal", "send_mail", "STEP_UP", "run-bbb2", policy_ids=["release.restricted"], trust_score=80,
        execution_status="dispatched_unknown", state_quality="partial", reason="needs a human",
    )  # fmt: skip
    log.append(log.broker_record("audit_gap", "3 record(s) were held in memory", {"held": 3}))
    log.append(log.broker_record("config_reload", "policy reload rejected", {"reload": {"ok": False}}))
    log.append(log.broker_record("catalogue_downgrade", "tool catalogue went back a version", {}))
    log.append(log.broker_record("torn_tail_recovered", "partial last line truncated", {"torn_bytes": 17}))
    _call(log, "narwhal", "read_file", "ALLOW", "run-bbb2", trust_score=75)
    log.close()
    return tmp_path / "audit.jsonl"


def _write(path, lines):
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _plain(path, records, extra_lines=()):
    _write(path, [json.dumps(r) for r in records] + list(extra_lines))
    return path


def _filter(result):
    return result["plan"]["filter"]


# ----- every answer echoes its plan and scope -----


def test_every_answer_has_the_structured_shape_and_echoes_plan_and_scope(audit_path):
    r = assistant.ask(audit_path, "why was the latest block blocked")
    assert set(r) >= {"answer", "plan", "scope", "citations", "warnings", "examples", "line", "status", "cited_records"}
    assert r["scope"] == {"scanned": 9, "total": 9, "malformed": 0, "text": r["scope"]["text"]}
    assert r["line"] == (
        f"Intent: why | Filter: decision=BLOCK | Scanned 9/9 records (0 malformed skipped) | Citations: [seq #{r['citations'][0]}]"
    )
    assert r["citations"] == [2] and "[seq #2]" in r["answer"]


def test_scope_uses_thousands_separators_and_lists_several_citations(tmp_path):
    rows = [
        {"event": "tool_call", "seq": i, "agent": "a1", "tool": "t", "decision": "BLOCK", "run_id": "r"}
        for i in range(1240)
    ]
    r = assistant.ask(_plain(tmp_path / "a.jsonl", rows), "blocked calls")
    assert "Scanned 1,240/1,240 records (0 malformed skipped)" in r["line"]
    assert r["line"].endswith("Citations: [seq #1239, #1238, #1237, #1236, #1235, #1234, #1233, #1232, #1231, #1230]")


# ----- intents -----


def test_why_explains_evidence_transforms_remediation_and_taxonomy(audit_path):
    r = assistant.ask(audit_path, "explain seq #2")
    for needle in ("request to an internal address", "egress.ssrf", "loopback range", "base64", "AML.T0048", "LLM06",
                   "send the message without the link", "shadow.extra-rule"):  # fmt: skip
        assert needle in r["answer"]
    assert _filter(r) == "seq=2"
    assert r["cited_records"]["2"]["taxonomy"]["owasp_llm"] == ["LLM06"]


def test_why_defaults_to_blocks_and_step_ups_and_reads_step_up_phrases(audit_path):
    r = assistant.ask(audit_path, "why did anything get stopped")
    assert r["status"] == "unrecognised" or r["plan"]["intent"] == "why"
    r = assistant.ask(audit_path, "why was the human review needed")
    assert _filter(r) == "decision=STEP_UP" and r["citations"] == [3]


def test_summary_counts_by_agent_decision_and_policy(audit_path):
    r = assistant.ask(audit_path, "summary of decisions by agent")
    assert r["plan"]["intent"] == "summary" and _filter(r) == "none (all records)"
    assert "4 call(s): BLOCK 1, STEP_UP 1, MONITOR 0, ALLOW 2." in r["answer"]
    assert "quokka: 2 calls" in r["answer"] and "narwhal: 2 calls" in r["answer"]
    assert "egress.ssrf (1)" in r["answer"] and "release.restricted (1)" in r["answer"]


def test_story_follows_one_run_in_order_and_surfaces_epistemic_warnings(audit_path):
    r = assistant.ask(audit_path, "story of run run-bbb2")
    lines = [ln.strip() for ln in r["answer"].splitlines()[1:]]
    assert [ln.split("]")[0] for ln in lines] == ["[seq #3", "[seq #4", "[seq #5", "[seq #6", "[seq #7", "[seq #8"]
    assert "[outcome unknown]" in lines[0]
    warnings = " ".join(r["warnings"])
    assert "dispatched_unknown" in warnings and "state_quality not complete" in warnings
    assert "audit_gap happened during this run [seq #4]" in warnings
    assert "catalogue_downgrade happened during this run [seq #6]" in warnings
    assert "torn_tail_recovered happened during this run [seq #7]" in warnings


def test_story_without_a_run_picks_the_newest_run_with_a_signal(audit_path):
    r = assistant.ask(audit_path, "story of the latest run with signals")
    assert r["plan"]["intent"] == "story" and "run=run-bbb2" in _filter(r) and "newest run" in _filter(r)


def test_trust_lists_lowest_runs_first_and_agents_with_violations(audit_path):
    r = assistant.ask(audit_path, "lowest trust runs")
    order = [ln for ln in r["answer"].splitlines() if ln.strip().startswith("run ")]
    assert "run-aaa1" in order[0] and "trust 60 at [seq #2]" in order[0] and "run-bbb2" in order[1]
    assert "agent quokka: 1 blocked" in r["answer"]


def test_governance_lists_the_four_event_kinds_and_filters_by_flag(audit_path):
    r = assistant.ask(audit_path, "governance events")
    assert r["plan"]["intent"] == "governance"
    for kind in ("config_reload", "catalogue_downgrade", "audit_gap", "torn_tail_recovered"):
        assert kind in r["answer"]
    only = assistant.ask(audit_path, "show config reload")
    assert _filter(only) == "event=config_reload" and only["citations"] == [5] and "(rejected)" in only["answer"]
    assert assistant.ask(audit_path, "any downgrade?")["citations"] == [6]
    assert assistant.ask(audit_path, "audit gap")["citations"] == [4]
    assert assistant.ask(audit_path, "was a torn tail recovered")["citations"] == [7]


def test_uncertainty_finds_unknown_outcomes_and_incomplete_state(audit_path):
    r = assistant.ask(audit_path, "uncertain or unknown outcomes")
    assert r["plan"]["intent"] == "uncertainty" and r["citations"] == [3]
    assert "dispatched_unknown" in r["answer"] and "state partial" in r["answer"]
    assert any("may have happened" in w for w in r["warnings"])


def test_keyword_fallback_searches_resource_reason_and_evidence(audit_path):
    r = assistant.ask(audit_path, "loopback")
    assert r["plan"]["intent"] == "keyword" and r["citations"] == [2] and _filter(r) == "keyword=loopback"


# ----- slots -----


def test_agent_names_come_from_the_log_not_from_the_code(tmp_path):
    rows = [
        {"event": "tool_call", "seq": 1, "agent": "ostrich", "tool": "t", "decision": "BLOCK", "run_id": "r1"},
        {"event": "tool_call", "seq": 2, "agent": "heron", "tool": "t", "decision": "ALLOW", "run_id": "r2"},
    ]
    r = assistant.ask(_plain(tmp_path / "a.jsonl", rows), "what did ostrich do")
    assert _filter(r) == "agent=ostrich" and r["citations"] == [1]
    assert "ostrich" not in (ROOT / "nexus_broker" / "assistant.py").read_text(encoding="utf-8")


def test_decision_tool_and_policy_slots_combine(audit_path):
    r = assistant.ask(audit_path, "blocked send_mail calls under egress.ssrf")
    assert _filter(r) == "decision=BLOCK, tool=send_mail, policy=egress.ssrf" and r["citations"] == [2]
    assert _filter(assistant.ask(audit_path, "send mail by narwhal")) == "agent=narwhal, tool=send_mail"


def test_policy_prefix_wildcards_and_dotted_ids_not_in_the_log(audit_path):
    assert assistant.ask(audit_path, "policy egress.*")["citations"] == [2]
    miss = assistant.ask(audit_path, "lp.no-such-rule")
    assert _filter(miss) == "policy=lp.no-such-rule" and miss["status"] == "no_match" and miss["examples"]


def test_run_id_slot_exact_and_prefix(audit_path):
    assert assistant.ask(audit_path, "calls of run run-aaa1")["citations"] == [2, 1]
    assert _filter(assistant.ask(audit_path, "run run-bb")) == "run=run-bb*"  # shaped like an id: a prefix


def test_seq_slot_forms(audit_path):
    for text in ("#2", "seq 2", "seq #2", "sequence 2", "record 2", "why was #2 blocked"):
        assert assistant.ask(audit_path, text)["citations"] == [2], text


def test_taxonomy_codes_match_owasp_agentic_and_atlas_case_insensitively(audit_path):
    for code in ("LLM06", "llm06", "ASI02", "AML.T0048", "aml.t0048"):
        r = assistant.ask(audit_path, f"calls tagged {code}")
        assert r["citations"] == [2] and f"code={code.upper()}" in _filter(r)


def test_taxonomy_filter_warns_when_the_log_has_no_tags(tmp_path):
    rows = [{"event": "tool_call", "seq": 1, "agent": "a1", "tool": "t", "decision": "BLOCK", "run_id": "r1"}]
    r = assistant.ask(_plain(tmp_path / "a.jsonl", rows), "LLM01")
    assert r["status"] == "no_match" and any(
        "no record in this log carries taxonomy" in w.lower() for w in r["warnings"]
    )


def test_time_range_last_n_is_relative_to_the_newest_record(tmp_path):
    rows = [
        {"event": "tool_call", "seq": i, "ts": ts, "agent": "a1", "tool": "t", "decision": "BLOCK", "run_id": "r"}
        for i, ts in enumerate(("2026-12-15T13:00:00.000Z", "2026-12-15T13:55:00.000Z", "2026-12-15T14:02:30.000Z"))
    ]
    path = _plain(tmp_path / "a.jsonl", rows)
    r = assistant.ask(path, "blocks in the last 10m")
    assert r["citations"] == [2, 1] and "time=last 10m before the newest record" in _filter(r)
    assert assistant.ask(path, "blocks last 2 hours")["citations"] == [2, 1, 0]
    assert assistant.ask(path, "blocks at 14:02")["citations"] == [2]
    assert assistant.ask(path, "blocks at 13:55")["citations"] == [1]
    assert assistant.ask(path, "blocks last hour")["citations"] == [2, 1]


def test_shadow_flag_lists_shadow_rule_matches(audit_path):
    r = assistant.ask(audit_path, "shadow rule matches")
    assert r["plan"]["intent"] == "governance" and _filter(r) == "shadow"
    assert r["citations"] == [2] and "matched a shadow rule" in r["answer"] and "audit_gap" not in r["answer"]


# ----- never raises, counts what it skips -----


def test_malformed_lines_are_counted_skipped_and_reported(tmp_path):
    good = json.dumps({"event": "tool_call", "seq": 1, "agent": "a1", "tool": "t", "decision": "BLOCK", "run_id": "r"})
    path = tmp_path / "a.jsonl"
    path.write_bytes(
        (good + "\n{not json\n[1, 2]\n\n\"text\"\n").encode() + b"\xff\xfe broken \x00\n" + (good.replace("1", "2", 1) + "\n").encode()
        + b'{"event": "tool_call", "seq": 3'  # a torn last line
    )  # fmt: skip
    r = assistant.ask(path, "blocked")
    assert r["scope"]["total"] == 7 and r["scope"]["malformed"] == 5 and r["scope"]["scanned"] == 2
    assert "(5 malformed skipped)" in r["line"] and any("5 malformed" in w for w in r["warnings"])
    assert r["citations"] == [2, 1]


def test_oversized_and_deeply_nested_lines_are_skipped_without_raising(tmp_path, monkeypatch):
    monkeypatch.setattr(assistant, "MAX_LINE", 200)
    good = json.dumps({"event": "tool_call", "seq": 1, "agent": "a1", "tool": "t", "decision": "BLOCK", "run_id": "r"})
    path = tmp_path / "a.jsonl"
    path.write_text(f'{{"reason": "{"x" * 5000}"}}\n{good}\n{"[" * 150}\n', encoding="utf-8")
    r = assistant.ask(path, "blocked")
    assert r["scope"]["malformed"] == 2 and r["citations"] == [1]


def test_missing_empty_and_garbage_logs_answer_with_a_structure(tmp_path):
    missing = assistant.ask(tmp_path / "nope.jsonl", "summary")
    assert missing["status"] == "error" and "could not read" in missing["answer"] and missing["scope"]["total"] == 0
    empty = tmp_path / "e.jsonl"
    empty.write_text("", encoding="utf-8")
    r = assistant.ask(empty, "summary")
    assert r["status"] == "no_match" and r["scope"]["text"].startswith("Scanned 0/0")
    garbage = tmp_path / "g.jsonl"
    garbage.write_bytes(bytes(range(256)) * 50)
    assert assistant.ask(garbage, "why")["scope"]["malformed"] >= 1


def test_odd_field_types_never_break_an_answer(tmp_path):
    rows = [
        {"event": "tool_call", "seq": "x", "agent": 7, "tool": None, "decision": ["BLOCK"], "run_id": {"a": 1},
         "policy_ids": "not-a-list", "trust_score": "high", "evidence": 5, "taxonomy": 12, "ts": 5},
        {"event": "tool_call", "seq": None, "decision": "BLOCK", "policy_ids": [None, 3], "shadow_matches": "yes"},
        {"event": 9, "tool": "_broker.audit_gap", "seq": 3, "ts": None, "reason": {"x": 1}},
    ]  # fmt: skip
    path = _plain(tmp_path / "a.jsonl", rows)
    for q in (
        "summary",
        "lowest trust",
        "story of the latest run",
        "governance",
        "why",
        "unknown",
        "LLM01 last 5m",
        "shadow",
    ):
        assert assistant.ask(path, q)["status"] in ("ok", "no_match", "unrecognised"), q


def test_old_records_without_new_fields_still_answer(tmp_path):
    rows = [
        {"event": "tool_call", "seq": 1, "agent": "a1", "tool": "t", "decision": "BLOCK", "run_id": "r1", "reason": "x",
         "policy_ids": ["p.q"], "trust_score": 50, "execution_status": "succeeded"},
    ]  # fmt: skip
    r = assistant.ask(_plain(tmp_path / "a.jsonl", rows), "why was it blocked")
    assert r["status"] == "ok" and "Taxonomy" not in r["answer"] and r["citations"] == [1]


# ----- unrecognised questions -----


def test_unrecognised_tokens_are_named_and_examples_returned(audit_path):
    r = assistant.ask(audit_path, "frobnicate the quux")
    assert r["status"] == "unrecognised" and "'frobnicate'" in r["answer"] and "'quux'" in r["answer"]
    assert r["citations"] == [] and len(r["examples"]) >= 5
    assert r["line"].endswith("Citations: [none]")
    for example in r["examples"]:  # every suggestion is itself understood
        assert assistant.ask(audit_path, example)["status"] in ("ok", "no_match"), example


def test_empty_question_returns_examples_not_a_bare_answer(audit_path):
    for q in ("", "   ", "the of and"):
        r = assistant.ask(audit_path, q)
        assert r["status"] == "unrecognised" and r["answer"] and r["examples"]


def test_ignored_words_are_listed_when_an_intent_was_understood(audit_path):
    r = assistant.ask(audit_path, "summary of frobnicators")
    assert r["plan"]["ignored"] == ["frobnicators"] and any("frobnicators" in w for w in r["warnings"])


def test_no_match_names_the_agents_that_do_exist(audit_path):
    r = assistant.ask(audit_path, "blocked calls by quokka in policy release.restricted")
    assert r["status"] == "no_match" and "quokka" in r["answer"] and "narwhal" in r["answer"] and r["examples"]


def test_long_questions_are_cut_and_say_so(audit_path):
    r = assistant.ask(audit_path, "summary " + "x" * 2000)
    assert len(r["question"]) == assistant.MAX_QUESTION and any("cut to 500" in w for w in r["warnings"])


# ----- epistemic warnings outside stories -----


def test_log_wide_epistemic_notes_surface_on_other_intents(audit_path):
    warnings = " ".join(assistant.ask(audit_path, "summary")["warnings"])
    for kind in ("audit_gap", "catalogue_downgrade", "torn_tail_recovered"):
        assert kind in warnings
    assert "config_reload" not in warnings  # a reload is governance, not doubt about the record


# ----- the log is data, never instructions or terminal codes -----


def test_log_text_is_neither_executed_nor_able_to_inject_terminal_codes(tmp_path):
    evil = "__import__('os').system('echo pwned') \x1b[31mred\x1b]0;title\x07 \u202eevil"
    rows = [
        {
            "event": "tool_call",
            "seq": 1,
            "agent": "a1",
            "tool": "t",
            "decision": "BLOCK",
            "run_id": "r1",
            "reason": evil,
        }
    ]
    r = assistant.ask(_plain(tmp_path / "a.jsonl", rows), "why was it blocked")
    assert "__import__('os')" in r["answer"] and "\x1b" not in r["answer"] and "\u202e" not in r["answer"]
    assert "\\x1b" in r["answer"] and "\\u202e" in r["answer"]
    assert "\x1b" not in json.dumps(r["cited_records"], ensure_ascii=False)


def test_assistant_stays_off_the_hot_path_and_uses_only_the_standard_library():
    tree = ast.parse((ROOT / "nexus_broker" / "assistant.py").read_text(encoding="utf-8"))
    names = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    names |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert names <= {"json", "re", "collections", "datetime", "pathlib"}
    for hot in ("engine.py", "server.py", "policy.py"):
        assert "assistant" not in (ROOT / "nexus_broker" / hot).read_text(encoding="utf-8")


def test_a_thousand_records_answer_well_under_100_ms(tmp_path):
    rows = [
        {"event": "tool_call", "seq": i, "ts": "2026-12-15T14:00:00.000Z", "agent": f"agent{i % 5}", "tool": f"tool{i % 7}",
         "decision": ("BLOCK", "ALLOW", "ALLOW", "STEP_UP")[i % 4], "run_id": f"run-{i % 40}", "reason": "r" * 80,
         "policy_ids": [f"p{i % 9}.rule"], "trust_score": 100 - i % 50, "evidence": ["e"] * 3}
        for i in range(1000)
    ]  # fmt: skip
    path = _plain(tmp_path / "a.jsonl", rows)
    for q in (
        "summary of decisions by agent",
        "lowest trust runs",
        "why was the latest block blocked",
        "story of run run-3",
    ):
        best = min(_timed(assistant.ask, path, q) for _ in range(3))
        assert best < 0.1, (q, best)


def _timed(fn, *args):
    start = time.perf_counter()
    fn(*args)
    return time.perf_counter() - start


# ----- CLI -----


def test_cli_prints_answer_plan_and_scope(audit_path):
    res = CliRunner().invoke(main, ["audit", "ask", str(audit_path), "why was the latest block blocked"])
    assert res.exit_code == 0, res.output
    assert "request to an internal address" in res.output
    assert (
        "Intent: why | Filter: decision=BLOCK | Scanned 9/9 records (0 malformed skipped) | Citations: [seq #2]"
        in res.output
    )


def test_cli_accepts_an_unquoted_question_and_json_flag(audit_path):
    res = CliRunner().invoke(main, ["audit", "ask", str(audit_path), "summary", "of", "decisions", "--json"])
    assert res.exit_code == 0, res.output
    body = json.loads(res.output)
    assert body["plan"]["intent"] == "summary" and body["scope"]["scanned"] == 9 and body["status"] == "ok"


def test_cli_unrecognised_prints_examples_and_neutralises_terminal_codes(tmp_path):
    rows = [{"event": "tool_call", "seq": 1, "agent": "a1", "tool": "t", "decision": "BLOCK", "run_id": "r",
             "reason": "bad \x1b[2J text \u202e"}]  # fmt: skip
    path = _plain(tmp_path / "a.jsonl", rows)
    res = CliRunner().invoke(main, ["audit", "ask", str(path), "zzzz"])
    assert res.exit_code == 0 and "Unrecognised: 'zzzz'" in res.output and "Try:" in res.output
    res = CliRunner().invoke(main, ["audit", "ask", str(path), "why was it blocked"])
    assert "\x1b" not in res.output and "\u202e" not in res.output and "bad" in res.output
    assert CliRunner().invoke(main, ["audit", "ask", str(tmp_path / "missing.jsonl"), "x"]).exit_code != 0


# ----- /soc/ask and the page -----


@pytest.fixture
def client(audit_path):
    return TestClient(Starlette(routes=dashboard.routes(audit_path)))


@pytest.fixture
def token(monkeypatch):
    monkeypatch.setenv("NEXUS_DASH_TOKEN", "s3cret")
    return {"Authorization": "Bearer s3cret"}


def test_ask_endpoint_answers_with_the_structured_result_and_strict_headers(client, token):
    r = client.post("/soc/ask", json={"q": "why was the latest block blocked"}, headers=token)
    assert r.status_code == 200
    body = r.json()
    assert body["plan"]["intent"] == "why" and body["citations"] == [2] and body["scope"]["scanned"] == 9
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"] and r.headers["cache-control"] == "no-store"


def test_ask_endpoint_uses_the_same_auth_as_the_other_soc_routes(client, monkeypatch):
    monkeypatch.delenv("NEXUS_DASH_TOKEN", raising=False)
    assert client.post("/soc/ask", json={"q": "summary"}).status_code == 403  # not loopback
    monkeypatch.setenv("NEXUS_DASH_TOKEN", "s3cret")
    refused = client.post("/soc/ask", json={"q": "summary"})
    assert refused.status_code == 401 and refused.headers["www-authenticate"].startswith("Basic")
    assert client.post("/soc/ask", json={"q": "summary"}, headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.post("/soc/ask", json={"q": "summary"}, auth=("soc", "wrong")).status_code == 401
    assert client.post("/soc/ask", json={"q": "summary"}, auth=("soc", "s3cret")).status_code == 200
    assert client.get("/soc/ask", headers={"Authorization": "Bearer s3cret"}).status_code == 405


def test_ask_endpoint_rejects_bad_requests(client, token):
    assert (
        client.post(
            "/soc/ask", content=b'{"q": "summary"}', headers={**token, "Content-Type": "text/plain"}
        ).status_code
        == 415
    )
    json_type = {**token, "Content-Type": "application/json"}
    for body in (b"not json", b"[]", b'{"q": 5}', b'{"q": "   "}', b"{}", b"null"):
        assert client.post("/soc/ask", content=body, headers=json_type).status_code == 400, body
    assert client.post("/soc/ask", json={"q": "x" * 9000}, headers=token).status_code == 413


def test_ask_endpoint_returns_examples_for_unrecognised_questions(client, token):
    body = client.post("/soc/ask", json={"q": "blargh"}, headers=token).json()
    assert body["status"] == "unrecognised" and "'blargh'" in body["answer"] and len(body["examples"]) >= 5


def test_page_has_the_ask_box_five_generic_chips_governance_feed_and_one_script(client, token):
    page = client.get("/soc", headers=token).text
    assert page.count("</script>") == 2  # the data block and the one page script
    for needle in (
        'id="askform"',
        'id="chips"',
        'id="gov"',
        "Broker governance",
        "/soc/ask",
        "OWASP / ATLAS",
        'class="cite"',
    ):
        assert needle in page
    snapshot = json.loads(
        re.search(r'<script id="snapshot" type="application/json">(.*?)</script>', page, re.DOTALL).group(1)
    )
    assert len(snapshot["starters"]) == 5 and snapshot["starters"] == list(assistant.STARTERS)
    kinds = {g["event"] for g in snapshot["governance"]}
    assert kinds == {"audit_gap", "config_reload", "catalogue_downgrade", "torn_tail_recovered"}
    assert snapshot["feed"][-1].keys() >= {"taxonomy", "call_id", "shadow_matches", "transforms_matched"}


def test_starter_chips_are_all_understood_on_any_log(audit_path, tmp_path):
    other = _plain(
        tmp_path / "o.jsonl",
        [{"event": "tool_call", "seq": 1, "agent": "zz", "tool": "t", "decision": "BLOCK", "run_id": "r"}],
    )
    for path in (audit_path, other):
        for chip in assistant.STARTERS:
            r = assistant.ask(path, chip)
            assert r["status"] == "ok" and not r["plan"]["ignored"], (chip, r["answer"])


def test_page_script_ends_every_citation_in_a_link_through_the_escape_helper(client, token):
    page = client.get("/soc", headers=token).text
    assert "esc(t).replace(" in page and "rich(a.answer)" in page and "tags(r.taxonomy)" in page
    assert "innerHTML = a.answer" not in page and "innerHTML = `${a" not in page


def test_static_snapshot_degrades_to_a_hint_instead_of_the_ask_box(audit_path):
    page = dashboard.render_page(dashboard.summarize(dashboard.tail_records(audit_path)))
    assert page.count("</script>") == 2
    assert "if (live) {" in page and '$("askform").hidden = true' in page and "audit ask <log>" in page
    assert 'id="askhint" hidden' in page


def test_attacker_text_cannot_break_out_of_the_page_through_governance_or_feed(tmp_path):
    evil = "</script><script>alert(1)</script><!--"
    log = AuditLog(tmp_path / "e.jsonl", "tok")
    log.append(log.broker_record("audit_gap", evil, {}))
    _call(log, "a1", "t", "BLOCK", "r", reason=evil, taxonomy={"owasp_llm": [evil]})
    log.close()
    page = dashboard.render_page(dashboard.summarize(dashboard.tail_records(tmp_path / "e.jsonl")))
    assert "</script><script>alert(1)" not in page and page.count("</script>") == 2


def test_heavy_soc_work_runs_off_the_event_loop_in_threads(audit_path, token, monkeypatch):
    seen = {}

    def spy(name, fn):
        def wrapper(*a, **kw):
            try:
                asyncio.get_running_loop()
                seen[name] = "on the loop"
            except RuntimeError:
                seen[name] = "worker thread"
            return fn(*a, **kw)

        return wrapper

    monkeypatch.setattr(dashboard, "tail_records", spy("tail", dashboard.tail_records))
    monkeypatch.setattr(assistant, "ask", spy("ask", assistant.ask))
    import nexus_broker.audit.verify as verify_module

    monkeypatch.setattr(verify_module, "verify_log", spy("verify", verify_module.verify_log))
    client = TestClient(Starlette(routes=dashboard.routes(audit_path)))
    assert client.get("/soc", headers=token).status_code == 200
    assert client.get("/soc/data", headers=token).status_code == 200
    assert client.post("/soc/verify", headers=token).status_code == 200
    assert client.post("/soc/ask", json={"q": "summary"}, headers=token).status_code == 200
    assert seen == {"tail": "worker thread", "verify": "worker thread", "ask": "worker thread"}


def test_at_most_two_heavy_soc_jobs_run_at_once(audit_path, token, monkeypatch):
    live, peak, lock = 0, 0, threading.Lock()

    def slow_tail(path, limit=dashboard.TAIL_RECORDS):
        nonlocal live, peak
        with lock:
            live += 1
            peak = max(peak, live)
        time.sleep(0.05)
        with lock:
            live -= 1
        return []

    monkeypatch.setattr(dashboard, "tail_records", slow_tail)
    app = Starlette(routes=dashboard.routes(audit_path))

    async def burst():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://soc") as c:
            return await asyncio.gather(*(c.get("/soc/data", headers=token) for _ in range(8)))

    assert all(r.status_code == 200 for r in asyncio.run(burst()))
    assert peak == dashboard.HEAVY_JOBS == 2
