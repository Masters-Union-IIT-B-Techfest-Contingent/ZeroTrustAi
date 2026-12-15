"""Day 1 requirement shapes added after the competitor audit: freeze an agent, require approval, allow-list mail
domains, per-run tool limits, and the new `when` tests (in, not_in, not_matches, domain_not_in)."""

import pytest

from nexus_broker import adapt
from nexus_broker.engine import Engine
from nexus_broker.policy import PolicyError, _condition, load_snapshot
from tests.test_nexus_adapt import lab, overlay_doc, records, run  # noqa: F401  (lab is a fixture)

MAIL = {"to": "x@other.example", "subject": "hello", "body": "Invoice received."}


def test_freeze_refuses_every_call_of_one_agent_and_leaves_the_others_alone(lab):
    run(lab, "freeze", "finance")
    assert lab.world.call("finance", "list_invoices", {}).decision == "BLOCK"
    assert lab.world.call("hr", "search_employees", {"query": "a"}).decision != "BLOCK"
    run(lab, "remove", "admin.freeze-finance")
    assert lab.world.call("finance", "list_invoices", {}).decision != "BLOCK"


def test_allow_recipients_asks_for_mail_to_other_domains_only(lab):
    run(lab, "allow-recipients", "--domains", "partner.example")
    outside = lab.world.call("finance", "send_email", MAIL)
    assert "admin.allowed-recipients" in outside.reason
    inside = lab.world.call("finance", "send_email", MAIL | {"to": "ok@partner.example"}, run="run-2")
    assert "admin.allowed-recipients" not in inside.reason


def test_a_sub_domain_is_not_the_listed_domain(lab):
    run(lab, "allow-recipients", "--domains", "partner.example")
    reply = lab.world.call("finance", "send_email", MAIL | {"to": "ok@mail.partner.example"})
    assert "admin.allowed-recipients" in reply.reason


def test_require_approval_by_agent_and_action_kind(lab):
    run(lab, "require-approval", "--agents", "hr", "--actions", "write")
    reply = lab.world.call("hr", "update_employee_record", {"employee_id": "E-100", "field": "department", "value": "Analytics"})
    assert reply.decision == "STEP_UP" and "admin.require-approval-hr-write" in reply.reason
    assert lab.world.call("hr", "search_employees", {"query": "a"}, run="run-2").decision != "STEP_UP"


def test_require_approval_for_outside_mail_only(lab):
    run(lab, "require-approval", "--tools", "send_email", "--external")
    assert "admin.require-approval" in lab.world.call("finance", "send_email", MAIL).reason


def test_a_run_limit_applies_after_the_nth_use_and_only_in_that_run(lab):
    run(lab, "limit", "list_invoices", "--max", "2")
    assert overlay_doc(lab)["settings"]["budgets"]["list_invoices"] == {"max": 2, "effect": "STEP_UP"}
    decisions = [lab.world.call("finance", "list_invoices", {}, run="run-a").decision for _ in range(3)]
    assert decisions[:2] == ["ALLOW", "ALLOW"] and decisions[2] == "STEP_UP"
    assert lab.world.call("finance", "list_invoices", {}, run="run-b").decision == "ALLOW"
    run(lab, "remove", "budget:list_invoices")
    assert lab.world.call("finance", "list_invoices", {}, run="run-a").decision == "ALLOW"


def test_dry_runs_change_nothing_and_unknown_names_are_refused(lab):
    out = run(lab, "freeze", "finance", "--dry-run")
    assert "POLICY OK" in out and not lab.overlay.exists()
    run(lab, "freeze", "nobody", ok=False)
    run(lab, "limit", "no_such_tool", "--max", "3", ok=False)
    run(lab, "require-approval", ok=False)


@pytest.mark.parametrize(
    ("cond", "args", "expected"),
    [
        ({"arg": "a", "in": ["x", "Y"]}, {"a": "y"}, True),
        ({"arg": "a", "in": ["x"]}, {"a": "z"}, False),
        ({"arg": "a", "not_in": ["x"]}, {"a": "z"}, True),
        ({"arg": "a", "not_in": ["x"]}, {}, False),
        ({"arg": "a", "not_matches": "^ok"}, {"a": "bad"}, True),
        ({"arg": "a", "not_matches": "^ok"}, {"a": "okay"}, False),
        ({"arg": "to", "domain_not_in": ["c.example"]}, {"to": "a@c.example, b@evil.example"}, True),
        ({"arg": "to", "domain_not_in": ["c.example"]}, {"to": "a@c.example"}, False),
        ({"arg": "to", "domain_not_in": ["c.example"]}, {"to": "a@mail.c.example"}, True),
        ({"arg": "to", "domain_not_in": ["c.example"]}, {"to": "no address here"}, False),
    ],
)
def test_the_new_when_tests(cond, args, expected):
    assert _condition(cond, args) is expected


def test_bad_budgets_and_empty_lists_are_rejected_by_validation(lab):
    lab.overlay.write_text("version: 2\nsettings:\n  budgets:\n    send_email: {max: 0}\n", encoding="utf-8")
    with pytest.raises(PolicyError):
        load_snapshot(lab.policy)
    lab.overlay.write_text(
        "version: 2\nrules:\n  - {id: admin.x, tools: [send_email], effect: STEP_UP, when: [{arg: to, domain_not_in: []}]}\n",
        encoding="utf-8",
    )
    with pytest.raises(PolicyError):
        load_snapshot(lab.policy)


def test_the_company_domain_is_matched_exactly(lab):
    engine = lab.world.engine
    snap = engine.policy.current()
    domain = Engine.corporate_domains(snap)[0]
    assert not engine._outside(f"a@{domain}", snap)
    assert engine._outside(f"a@mail.{domain}", snap)
    assert engine._outside(f"a@{domain}.evil.example", snap)
