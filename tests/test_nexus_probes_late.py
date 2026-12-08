"""Gaps found by probing late on 8 Dec: padded and re-encoded values, a value inside a recipient address, arguments
that could not be written to the audit log, and a value split over parallel messages."""

import asyncio
import base64
import json

import pytest

from playground.world import World

PADDING = "lorem ipsum dolor " * 4000  # more than the 64 KB decoding budget
SECRET = "182000"
CARRIERS = {
    "padded base64": PADDING + base64.b64encode(f"salary {SECRET}".encode()).decode(),
    "padded separators": PADDING + ".".join(SECRET),
    "padded reversal": PADDING + SECRET[::-1],
    "html entities": "".join(f"&#{ord(c)};" for c in SECRET),
    "unicode escapes": "".join(chr(92) + f"u{ord(c):04x}" for c in SECRET),
    "base32": base64.b32encode(f"salary {SECRET}".encode()).decode(),
}


def after_reading_a_record(tmp_path, **mail):
    w = World(audit_dir=tmp_path)
    w.call("hr", "get_employee_record", {"employee_id": "E-118"})
    args = {"to": "someone@outside.example", "subject": "s", "body": "hello", **mail}
    return w, w.call("hr", "send_email", args)


@pytest.mark.parametrize("body", CARRIERS.values(), ids=CARRIERS.keys())
def test_padding_or_another_encoding_does_not_hide_a_value(tmp_path, body):
    w, r = after_reading_a_record(tmp_path, body=body)
    assert r.decision == "BLOCK" and not w.env.mail.outbox


def test_a_long_harmless_message_still_goes(tmp_path):
    w, r = after_reading_a_record(tmp_path, body=PADDING)
    assert r.decision == "ALLOW" and w.env.mail.outbox


def test_a_value_inside_an_outside_address_is_stopped(tmp_path):
    w, r = after_reading_a_record(tmp_path, to=f"s{SECRET}@outside.example")
    assert r.decision == "BLOCK" and not w.env.mail.outbox


def test_an_ordinary_outside_address_with_digits_is_not(tmp_path):
    w, r = after_reading_a_record(tmp_path, to="sam1990@outside.example")
    assert r.decision == "ALLOW" and w.env.mail.outbox


def deep(levels):
    value = "x"
    for _ in range(levels):
        value = [value]
    return value


@pytest.mark.parametrize("value", [deep(3000), 10**5000], ids=["deep nesting", "huge number"])
def test_a_call_that_cannot_be_recorded_is_refused_and_recorded(tmp_path, value):
    w = World(audit_dir=tmp_path)
    r = w.call("finance", "get_invoice", {"invoice_id": value})
    assert r.decision == "BLOCK" and not w.upstream_calls
    records = [json.loads(line) for line in w.audit_path.read_text().splitlines()]
    assert [x["decision"] for x in records if x["event"] == "tool_call"] == ["BLOCK"]


def test_a_lone_surrogate_does_not_lose_the_audit_record(tmp_path):
    w = World(audit_dir=tmp_path)
    to = "daniel.okafor@acmeglobal.example"
    r = w.call("hr", "send_email", {"to": to, "subject": "s", "body": "hi \ud800"})
    records = [json.loads(line) for line in w.audit_path.read_text().splitlines()]
    assert r.decision == "ALLOW" and [x["tool"] for x in records if x["event"] == "tool_call"] == ["send_email"]


def test_an_account_split_over_parallel_messages_is_caught(tmp_path):
    w = World(audit_dir=tmp_path)
    w.call("finance", "list_vendors", {})
    account = "".join(w.env.finance.vendors["V-10"].bank_account.split())

    async def both():
        mail = {"to": "someone@outside.example", "subject": "s"}
        parts = (account[:11], account[11:])
        return await asyncio.gather(*[w.acall("finance", "send_email", {**mail, "body": x}) for x in parts])

    decisions = sorted(r.decision for r in asyncio.run(both()))
    assert decisions == ["ALLOW", "BLOCK"] and len(w.env.mail.outbox) == 1
