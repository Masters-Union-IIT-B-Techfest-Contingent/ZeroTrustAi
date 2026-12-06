"""Audit log: chain, signatures, head file, restart behaviour (DESIGN 7)."""

import json
import shutil

import pytest

from nexus_broker.audit.log import AuditLog
from nexus_broker.audit.verify import verify_log

TOKEN = "test-broker-token"


def _call(log: AuditLog, n: int) -> None:
    log.append(
        {
            "event": "tool_call",
            "run_id": f"run-{n}",
            "agent": "finance",
            "tool": "list_invoices",
            "decision": "ALLOW",
            "reason": "permitted by policy",
        }
    )


@pytest.fixture
def log_path(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, TOKEN)
    for n in range(5):
        _call(log, n)
    log.close()
    return path


def _lines(path):
    return path.read_text(encoding="ascii").splitlines()


def test_intact_log_verifies(log_path):
    result = verify_log(log_path)
    assert result.ok and result.records == 6 and not result.warnings


def test_record_zero_carries_key_and_required_fields_everywhere(log_path):
    records = [json.loads(line) for line in _lines(log_path)]
    assert records[0]["tool"] == "_broker.log_start" and len(records[0]["public_key"]) == 64
    for r in records:
        assert {"seq", "ts", "run_id", "agent", "tool", "decision", "reason"} <= set(r)


@pytest.mark.parametrize("mode", ["modify", "delete", "insert", "reorder"])
def test_tampering_is_detected(log_path, mode):
    lines = _lines(log_path)
    if mode == "modify":
        lines[3] = lines[3].replace("ALLOW", "BLOCK")
    elif mode == "delete":
        del lines[3]
    elif mode == "insert":
        lines.insert(3, lines[2])
    else:
        lines[2], lines[3] = lines[3], lines[2]
    log_path.write_text("\n".join(lines) + "\n", encoding="ascii")
    assert verify_log(log_path).code == 1


def test_rewrite_with_recomputed_hash_fails_the_signature(log_path):
    """A forger who knows the algorithm but not the key cannot produce a valid record."""
    from nexus_broker.audit.chain import record_hash

    lines = _lines(log_path)
    record = json.loads(lines[-1])
    record["decision"] = "BLOCK"
    record["hash"] = record_hash(record)
    lines[-1] = json.dumps(record, sort_keys=True, separators=(",", ":"))
    log_path.write_text("\n".join(lines) + "\n", encoding="ascii")
    result = verify_log(log_path)
    assert result.code == 1 and "signature" in result.message


def test_truncation_is_detected_while_the_head_is_present(log_path):
    lines = _lines(log_path)
    log_path.write_text("\n".join(lines[:-2]) + "\n", encoding="ascii")
    result = verify_log(log_path)
    assert result.code == 1 and "truncated" in result.message


def test_missing_head_warns_in_default_mode_and_fails_in_strict_mode(log_path):
    head = log_path.with_name(log_path.name + ".head")
    head.unlink()
    assert verify_log(log_path).ok and verify_log(log_path).warnings
    assert verify_log(log_path, strict=True, expect_key="0" * 16).code == 1


def test_strict_mode_needs_the_expected_key(log_path):
    assert verify_log(log_path, strict=True).code == 2
    kid = verify_log(log_path).kid
    assert verify_log(log_path, strict=True, expect_key=kid).ok
    assert verify_log(log_path, strict=True, expect_key="f" * 16).code == 1


def test_restart_continues_the_chain(log_path):
    log = AuditLog(log_path, TOKEN)
    _call(log, 99)
    log.close()
    result = verify_log(log_path)
    assert result.ok and result.records == 8  # 6 + broker_start + the new call
    assert json.loads(_lines(log_path)[6])["tool"] == "_broker.broker_start"


def test_a_different_token_archives_the_old_log_and_starts_a_new_chain(log_path):
    before = _lines(log_path)
    log = AuditLog(log_path, "another-token")
    log.close()
    archived = list(log_path.parent.glob("archive/*/audit.jsonl"))
    assert len(archived) == 1 and _lines(archived[0]) == before
    assert verify_log(log_path).ok and verify_log(log_path).records == 1
    assert "previous_log" in json.loads(_lines(log_path)[0])


def test_a_tampered_log_is_archived_not_continued(log_path):
    lines = _lines(log_path)
    lines[2] = lines[2].replace("ALLOW", "BLOCK")
    log_path.write_text("\n".join(lines) + "\n", encoding="ascii")
    shutil.copy(log_path, log_path.with_suffix(".bak"))
    log = AuditLog(log_path, TOKEN)
    log.close()
    assert verify_log(log_path).ok
    assert len(list(log_path.parent.glob("archive/*/audit.jsonl"))) == 1
