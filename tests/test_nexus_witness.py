"""Stdout witness, `audit verify --witness`, the optional isolated key file and the torn-UTF-8 fix (Spec D)."""

import json
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from click.testing import CliRunner

from nexus_broker import cli
from nexus_broker.audit import log as log_module
from nexus_broker.audit.chain import key_id, verify_signature, witness_message
from nexus_broker.audit.log import WITNESS_PREFIX, AuditLog
from nexus_broker.audit.verify import verify_log

TOKEN = "witness-test-token"


def _tool_call(log: AuditLog, n: int, decision: str = "ALLOW") -> dict:
    return log.append(
        {
            "event": "tool_call",
            "run_id": f"run-{n}",
            "agent": "finance",
            "tool": "list_invoices",
            "decision": decision,
            "reason": "r",
        }
    )


def _witnesses(text: str) -> list[dict]:
    return [json.loads(line[len(WITNESS_PREFIX) :]) for line in text.splitlines() if line.startswith(WITNESS_PREFIX)]


def _verify(*args) -> tuple[int, str]:
    result = CliRunner().invoke(cli.main, ["audit", "verify", *map(str, args)])
    return result.exit_code, result.output


@pytest.fixture
def stdout_text(capsys):
    """What the broker has printed since the last call."""

    def read() -> str:
        return capsys.readouterr().out

    return read


# ----- emission -----


def test_start_emits_a_signed_witness(tmp_path, stdout_text):
    log = AuditLog(tmp_path / "a.jsonl", TOKEN)
    (w,) = _witnesses(stdout_text())
    assert w["v"] == 1 and w["seq"] == 0 and w["kid"] == log.kid and w["public_key"] == log.public_key
    assert key_id(w["public_key"]) == w["kid"]
    assert verify_signature(w["public_key"], witness_message(w["kid"], w["seq"], w["hash"], w["ts"]), w["sig"])
    first = json.loads((tmp_path / "a.jsonl").read_text(encoding="ascii").splitlines()[0])
    assert (w["hash"], w["ts"]) == (first["hash"], first["ts"])
    log.close()


def test_block_and_step_up_emit_but_allow_does_not(tmp_path, stdout_text):
    log = AuditLog(tmp_path / "a.jsonl", TOKEN)
    stdout_text()
    _tool_call(log, 1)
    assert _witnesses(stdout_text()) == []
    blocked = _tool_call(log, 2, "BLOCK")
    stepped = _tool_call(log, 3, "STEP_UP")
    seqs = [w["seq"] for w in _witnesses(stdout_text())]
    assert seqs == [blocked["seq"], stepped["seq"]]
    log.close()


def test_broker_events_emit(tmp_path, stdout_text):
    log = AuditLog(tmp_path / "a.jsonl", TOKEN)
    stdout_text()
    for event in ("config_reload", "catalogue_downgrade"):
        log.append(log.broker_record(event, "r", {}))
    assert len(_witnesses(stdout_text())) == 2
    log.close()
    log2 = AuditLog(tmp_path / "a.jsonl", TOKEN)  # a restart continues the chain: broker_start is witnessed
    (w,) = _witnesses(stdout_text())
    assert json.loads((tmp_path / "a.jsonl").read_text(encoding="ascii").splitlines()[w["seq"]])["tool"].endswith(
        "broker_start"
    )
    log2.close()


def test_every_25_records_and_every_5_seconds(tmp_path, stdout_text, monkeypatch):
    log = AuditLog(tmp_path / "a.jsonl", TOKEN)
    stdout_text()
    for n in range(24):
        _tool_call(log, n)
    assert _witnesses(stdout_text()) == []
    _tool_call(log, 24)  # the 25th record since the last witness
    assert len(_witnesses(stdout_text())) == 1
    monkeypatch.setattr(log_module, "WITNESS_SECONDS", 0.0)  # the time throttle
    _tool_call(log, 99)
    assert len(_witnesses(stdout_text())) == 1
    log.close()


def test_close_emits_the_last_record_once(tmp_path, stdout_text):
    log = AuditLog(tmp_path / "a.jsonl", TOKEN)
    stdout_text()
    last = _tool_call(log, 1)
    log.close()
    log.close()
    (w,) = _witnesses(stdout_text())
    assert (w["seq"], w["hash"]) == (last["seq"], last["hash"])


class _Broken:
    def __init__(self, exc):
        self.exc = exc

    def write(self, _s):
        raise self.exc

    def flush(self):
        raise self.exc


@pytest.mark.parametrize("exc", [BrokenPipeError(), OSError("disk"), ValueError("I/O operation on closed file")])
def test_a_broken_stdout_never_fails_the_audit(tmp_path, monkeypatch, exc):
    monkeypatch.setattr(sys, "stdout", _Broken(exc))
    log = AuditLog(tmp_path / "a.jsonl", TOKEN)
    assert _tool_call(log, 1, "BLOCK")["seq"] == 1
    log.close()
    assert verify_log(tmp_path / "a.jsonl").ok


def test_no_stdout_at_all(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "stdout", None)
    log = AuditLog(tmp_path / "a.jsonl", TOKEN)
    _tool_call(log, 1, "BLOCK")
    log.close()
    assert verify_log(tmp_path / "a.jsonl").ok


def test_scripts_that_send_stdout_to_devnull_keep_working(tmp_path):
    code = textwrap.dedent(
        """
        import sys
        from nexus_broker.audit.log import AuditLog
        log = AuditLog(sys.argv[1], "tok")
        log.append({"event": "tool_call", "run_id": "r", "agent": "a", "tool": "t", "decision": "BLOCK", "reason": "r"})
        log.close()
        """
    )
    done = subprocess.run(
        check=False,
        args=[sys.executable, "-c", code, str(tmp_path / "a.jsonl")],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert verify_log(tmp_path / "a.jsonl").ok


# ----- verify --witness -----


@pytest.fixture
def honest(tmp_path, stdout_text):
    """A log with a restart in the middle, and the broker's stdout with noise around the witness lines."""
    path = tmp_path / "audit" / "audit.jsonl"
    log = AuditLog(path, TOKEN)
    for n in range(4):
        _tool_call(log, n)
    log.close()
    printed = stdout_text()
    snapshot = tmp_path / "early"  # what an attacker could restore: an old log with its own, signed, old head
    snapshot.mkdir()
    shutil.copy(path, snapshot / path.name)
    shutil.copy(path.with_name(path.name + ".head"), snapshot / (path.name + ".head"))
    log = AuditLog(path, TOKEN)
    for n in range(4, 9):
        _tool_call(log, n, "BLOCK" if n % 2 else "ALLOW")
    log.close()
    noisy = "INFO: uvicorn started\n" + printed + stdout_text() + "127.0.0.1 - GET /soc 200\nNEXUS_WITNESSED nothing\n"
    witness = tmp_path / "stdout.log"
    witness.write_text(noisy, encoding="utf-8")
    return path, witness, snapshot / path.name


def test_witness_passes_on_an_honest_log_and_ignores_other_output(honest):
    path, witness, _ = honest
    code, out = _verify(path, "--witness", witness)
    assert code == 0 and "AUDIT OK" in out and "witness" in out


def test_witness_from_stdin(honest):
    path, witness, _ = honest
    result = CliRunner().invoke(
        cli.main, ["audit", "verify", str(path), "--witness", "-"], input=witness.read_text(encoding="utf-8")
    )
    assert result.exit_code == 0


def test_truncation_with_a_rolled_back_head_is_caught_only_by_the_witness(honest):
    path, witness, early = honest
    assert _verify(early)[0] == 0  # the old log and its old head are consistent: nothing inside them is wrong
    assert _verify(early, "--strict", "--expect-key", key_id(_pub(path)))[0] == 0
    code, out = _verify(early, "--witness", witness)
    assert code == 1 and "AUDIT FAIL" in out and "truncated or rolled back" in out


def test_a_log_resigned_by_another_key_is_caught_by_the_witness(honest, tmp_path):
    _, witness, _ = honest
    forged = tmp_path / "forged" / "audit.jsonl"
    other = AuditLog(forged, "an-attackers-token")
    for n in range(12):
        _tool_call(other, n)
    other.close()
    assert _verify(forged)[0] == 0  # internally perfect
    code, out = _verify(forged, "--witness", witness)
    assert code == 1 and "key substitution" in out


def test_same_key_but_rewritten_history_is_caught_by_the_hash(honest, tmp_path):
    _, witness, _ = honest
    other = tmp_path / "rewrite" / "audit.jsonl"
    log = AuditLog(other, TOKEN)  # the same key (an attacker with the token), a different history
    for n in range(12):
        _tool_call(log, 100 + n)
    log.close()
    code, out = _verify(other, "--witness", witness)
    assert code == 1 and "differs from the witnessed one" in out


def test_a_forged_or_edited_witness_fails(honest, tmp_path):
    path, witness, _ = honest
    lines = witness.read_text(encoding="utf-8").splitlines()
    index = next(i for i, line in enumerate(lines) if line.startswith(WITNESS_PREFIX))
    w = json.loads(lines[index][len(WITNESS_PREFIX) :])
    w["seq"] += 1000
    lines[index] = WITNESS_PREFIX + json.dumps(w)
    edited = tmp_path / "edited.log"
    edited.write_text("\n".join(lines) + "\n", encoding="utf-8")
    code, out = _verify(path, "--witness", edited)
    assert code == 1 and "signature does not verify" in out


def test_a_witness_file_without_witnesses_fails_closed(honest, tmp_path):
    path, _, _ = honest
    empty = tmp_path / "empty.log"
    empty.write_text("INFO: nothing here\n", encoding="utf-8")
    code, out = _verify(path, "--witness", empty)
    assert code == 1 and "no NEXUS_WITNESS lines" in out
    assert _verify(path, "--witness", tmp_path / "missing.log")[0] == 2


def test_expect_key_pins_the_witness_and_log_by_kid_or_public_key(honest):
    path, witness, _ = honest
    pub = _pub(path)
    assert _verify(path, "--witness", witness, "--expect-key", key_id(pub))[0] == 0
    assert _verify(path, "--witness", witness, "--expect-key", pub)[0] == 0
    code, out = _verify(path, "--witness", witness, "--expect-key", "0" * 16)
    assert code == 1 and "not the expected" in out
    assert _verify(path, "--witness", witness, "--expect-key", "zz")[0] == 2


def test_witness_text_is_printed_safely(honest, tmp_path):
    path, witness, _ = honest
    lines = witness.read_text(encoding="utf-8").splitlines()
    index = next(i for i, line in enumerate(lines) if line.startswith(WITNESS_PREFIX))
    w = json.loads(lines[index][len(WITNESS_PREFIX) :])
    w["kid"] = "\x1b[31mred\x1b]0;title\x07\u202e"
    lines[index] = WITNESS_PREFIX + json.dumps(w)
    hostile = tmp_path / "hostile.log"
    hostile.write_text("\n".join(lines) + "\n", encoding="utf-8")
    code, out = _verify(path, "--witness", hostile)
    assert code == 1 and "\x1b" not in out and "\u202e" not in out and "\x07" not in out


def _pub(path: Path) -> str:
    return json.loads(path.read_text(encoding="ascii").splitlines()[0])["public_key"]


# ----- NEXUS_AUDIT_KEY_FILE -----


def test_key_file_is_created_reused_and_replaces_the_derived_key(tmp_path, monkeypatch, stdout_text):
    key = tmp_path / "keys" / "audit.key"
    monkeypatch.setenv("NEXUS_AUDIT_KEY_FILE", str(key))
    first = AuditLog(tmp_path / "a.jsonl", TOKEN)
    _tool_call(first, 1)
    first.close()
    assert key.exists() and key.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")
    monkeypatch.delenv("NEXUS_AUDIT_KEY_FILE")
    derived = AuditLog(tmp_path / "derived.jsonl", TOKEN)
    derived.close()
    assert derived.kid != first.kid  # the file key is not derived from the token
    monkeypatch.setenv("NEXUS_AUDIT_KEY_FILE", str(key))
    second = AuditLog(tmp_path / "a.jsonl", "a-different-token")  # the token no longer matters
    assert second.kid == first.kid
    _tool_call(second, 2)
    second.close()
    result = verify_log(tmp_path / "a.jsonl")
    assert result.ok and result.kid == first.kid and result.records == 4  # start, call, restart, call


def test_key_file_argument_wins_and_witness_carries_its_key(tmp_path, stdout_text):
    key = tmp_path / "audit.key"
    log = AuditLog(tmp_path / "a.jsonl", TOKEN, key_path=key)
    (w,) = _witnesses(stdout_text())
    assert w["kid"] == log.kid
    log.close()
    again = AuditLog(tmp_path / "b.jsonl", TOKEN, key_path=key)
    assert again.kid == log.kid
    again.close()


def test_a_broken_key_file_stops_the_broker_instead_of_replacing_the_key(tmp_path):
    key = tmp_path / "audit.key"
    key.write_text("not a key", encoding="ascii")
    with pytest.raises(ValueError, match="not a PEM Ed25519"):
        AuditLog(tmp_path / "a.jsonl", TOKEN, key_path=key)
    assert key.read_text(encoding="ascii") == "not a key"


# ----- torn UTF-8 -----


@pytest.fixture
def torn(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, TOKEN)
    _tool_call(log, 1)
    log.close()
    with path.open("ab") as f:
        f.write(b'{"reason": "caf' + "é".encode()[:1])  # a write cut in the middle of a character
    return path


def test_torn_utf8_is_a_finding_not_a_traceback(torn):
    result = verify_log(torn)
    assert result.code == 1 and "not valid UTF-8" in result.message
    code, out = _verify(torn)
    assert code == 1 and "AUDIT FAIL" in out


def test_a_broker_restart_over_a_torn_log_archives_it_and_starts_clean(torn):
    log = AuditLog(torn, TOKEN)
    log.close()
    assert verify_log(torn).ok
    assert list(torn.parent.glob("archive/*/audit.jsonl"))
