"""Typed per-run state (Round 3, spec B).

The engine kept one untyped dict per run; 14 keys written in many places made it easy to count something twice, most
notably when an approved STEP_UP is re-checked. `RunState` is that same dict (so every caller and test that reads
`session["prov"]` still works) with the keys named, typed and created in one place, plus the discipline that goes with
them: a decision is *evaluated* read-only (`Engine.decide` before the outcome, `Engine.recheck` after an approval) and
the counters change exactly once, in `Engine.commit_outcome`.
"""

import threading
from typing import Literal

Quality = Literal["complete", "partial", "evicted"]


class RunState(dict):
    """One run's memory. Bounded by the engine (run count, idle time, bytes of text, fingerprints)."""

    def __init__(self, quality: Quality = "complete") -> None:
        super().__init__()
        self["lock"] = threading.RLock()
        if quality != "complete":
            self["quality"] = quality

    # --- typed views of the keys the engine and the detectors keep ---

    @property
    def url_inventory(self) -> dict[str, tuple[str, str]]:
        """Names and ids of Internal-or-stricter records this run read: value -> (resource, classification). Kept apart
        from the DLP fingerprints so a mail or a ticket reply is never judged against it; only a URL is."""
        return self.setdefault("url_inventory", {})

    @property
    def directory_emails(self) -> set[str]:
        """Addresses this run read out of directory-like records (employees, vendors), for the bulk-directory rule."""
        return self.setdefault("directory_emails", set())

    @property
    def protected_records(self) -> dict[tuple[str, str], dict]:
        """(resource, record id) -> {"cls": strongest class, "attrs": {field: value}} of Confidential/Restricted records."""
        return self.setdefault("protected_records", {})

    @property
    def counters(self) -> dict[str, int]:
        return {
            "violations": len(self.get("violations", ())),
            "risky_stepups": len(self.get("risky_stepups", ())),
            "approvals": self.get("approvals", 0),
        }


def inventory(session: dict) -> dict:
    """The url inventory of any session dict (tests pass plain dicts)."""
    return session.setdefault("url_inventory", {})


def directory(session: dict) -> set:
    return session.setdefault("directory_emails", set())


def protected(session: dict) -> dict:
    return session.setdefault("protected_records", {})
