"""The sandbox parses the verification command separately from the arguments passed to the CLI."""

import shlex
from unittest.mock import Mock

from nexus_broker import demo


def test_demo_passes_full_paths_for_verification_and_run_coverage(monkeypatch):
    executable = r"C:\Team Workspace\Python\python.exe"
    results = r"C:\Team Workspace\audit runs\bronze"
    monkeypatch.setattr(demo.sys, "executable", executable)
    monkeypatch.setattr(demo, "_listening", lambda port: False)
    monkeypatch.setattr(demo, "_wait", lambda *args: None)
    monkeypatch.setattr(demo.subprocess, "Popen", Mock())
    commands = []

    def fake_run(args, title):
        commands.append(args)
        if title == "Bronze":
            return 0, f"results: {results}\nBRONZE: PASS\n"
        return 0, "AUDIT: PASS\n"

    monkeypatch.setattr(demo, "_run", fake_run)
    assert demo.run_demo() == 0
    audit = commands[1]
    assert shlex.split(audit[audit.index("--verify") + 1]) == [
        executable,
        "-m",
        "nexus_broker",
        "audit",
        "verify",
        "{log}",
    ]
    assert audit[audit.index("--runs") + 1] == results
