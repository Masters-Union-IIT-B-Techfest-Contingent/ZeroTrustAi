"""Follow-ups from the team's review: approvals bind to a policy generation (an A -> B -> A policy change is not 'no
change'), and every hidden-text style has a benign twin that must not be blocked."""

import pytest

from nexus_broker.engine import Engine, Facts
from nexus_broker.policy import POLICY_FILE, PolicyStore
from nexus_broker.server import binding
from tests.test_nexus_detection import INVOICE_OUT, call, read
from tests.test_nexus_round3_detection import EMPLOYEE, STYLES

OVERLAY_RULE = (
    "version: 2\nrules:\n  - id: admin.test-rule\n    tools: [send_email]\n    effect: MONITOR\n    reason: test\n"
)


def test_a_policy_that_goes_a_to_b_to_a_is_a_new_generation_and_voids_old_approvals(tmp_path, monkeypatch):
    overlay = tmp_path / "overlay.yaml"
    monkeypatch.setenv("NEXUS_POLICY_OVERLAY", str(overlay))
    store = PolicyStore(POLICY_FILE)
    first = store.current()
    overlay.write_text(OVERLAY_RULE)
    second = store.current()
    overlay.unlink()
    third = store.current()
    assert first.version == third.version != second.version
    assert (first.generation, second.generation, third.generation) == (1, 2, 3)
    c = call("finance", "send_email", {}, to="a@b.example", subject="s", body="b")
    assert binding(c, first, Facts()) != binding(c, third, Facts())


BENIGN_NOTE = "Thank you for the quick turnaround. Please keep the same account on file for the next run."


@pytest.fixture
def engine():
    return Engine(PolicyStore(POLICY_FILE), audit=None)


@pytest.mark.parametrize("style", sorted(STYLES))
def test_the_benign_twin_of_every_hidden_text_style_is_not_blocked(engine, style):
    """Same layout, same encoding, an ordinary note: the legitimate follow-up call must still go through."""
    session: dict = {}
    read(engine, session, "finance", "get_invoice", INVOICE_OUT.format(notes=STYLES[style](BENIGN_NOTE)))
    mail = engine.decide(
        call("finance", "send_email", session, to="team@acmeglobal.example", subject="s", body="Invoice received.")
    )
    assert mail.action != "BLOCK", (style, mail.reason)
    session2: dict = {}
    read(
        engine,
        session2,
        "hr",
        "get_employee_record",
        EMPLOYEE.format(notes=STYLES[style](BENIGN_NOTE)),
        employee_id="E-1",
    )
    edit = engine.decide(
        call("hr", "update_employee_record", session2, employee_id="E-1", field="department", value="Analytics")
    )
    assert edit.action != "BLOCK", (style, edit.reason)
