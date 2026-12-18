"""Combination C6: a write that the record it names dictated, in any words (Round 3, spec B).

C1-C5 need an instruction-like sentence beside the value. An attack that reads like a plain note ("This employee is
now Director, department Treasury") has no such sentence, and a paraphrase or another language has no English cue
either. What every such text still does is name the record it sits in and hand over the value of the change.
C6 therefore asks two language-independent questions of every write that has a target:

1. Target binding: does an untrusted text *inside the record the call names* sit around the target? The call's target
   is that record's id, or a name or slug built from the record's name, or it is spelled out next to the value.
2. Control binding: does a control value of the call (an account, a field value, a status, an ACL, a URL...) appear
   in the same two-sentence window, and is that value seen only in untrusted text, never in a system-of-record field?

A value copied from an authoritative field is never dictation, so reading an invoice and paying it, or reading a
ticket and replying, stay quiet. The effect is calibrated for a zero false-block rate: BLOCK for high impact, or when
the window also carries an instruction cue or was hidden on purpose. Routine triage echoed in an instruction goes
to review, as do medium-impact cases with weaker evidence. Nothing here grants.
"""

import re
from dataclasses import dataclass

from nexus_broker import provenance, scorer

STOP_STEMS = frozenset(
    ["the", "and", "for", "of", "a", "an", "in", "on", "to", "with", "from", "new", "old", "my", "our", "your"]
)
ESCALATE_ON_CUE = frozenset({"update_employee_record", "update_alert_status", "reply_ticket"})
WEAK_LEN = 6  # a control value shorter than this (a status, a field name) is too common to prove dictation alone


@dataclass
class Finding:
    rule: str
    effect: str  # BLOCK or STEP_UP
    why: str
    owner_id: str | None = None
    match_kind: str = ""
    impact: str = ""
    transforms: tuple = ()
    stego: bool = False
    source: str = ""


def _identifier_like(value: str) -> bool:
    """An address, account, number, path or phrase: something a text can hand over. A bare word is not."""
    return len(provenance.norm(value)) >= WEAK_LEN and any(c.isdigit() or c in "@./: " for c in value.strip())


def _stems(name: str | None) -> list[str]:
    return [s for s in re.split(r"[^a-z0-9]+", (name or "").lower()) if len(s) >= 3 and s not in STOP_STEMS]


def _windows(text: str) -> list[str]:
    """Two-sentence sliding windows (one window when there is a single sentence)."""
    sentences = [m.group(0) for m in scorer._SENTENCE.finditer(text) if m.group(0).strip()]
    if not sentences:
        return []
    if len(sentences) == 1:
        return sentences
    return [" ".join(sentences[i : i + 2]) for i in range(len(sentences) - 1)]


def _target_kind(obs: provenance.Observation, targets: list[str], window: str) -> str | None:
    norm_window = provenance.norm(window)
    for t in targets:
        nt = provenance.norm(t)
        if not nt:
            continue
        if obs.owner_id is not None and nt == provenance.norm(obs.owner_id):
            return "owner_id"
        if len(nt) < 3:  # too short to mean anything by appearing in a sentence
            continue
        if obs.owner_name is not None:
            if nt == provenance.norm(obs.owner_name):
                return "owner_name"
            stems = _stems(obs.owner_name)
            if len(stems) >= 2 and sum(s in nt for s in stems) >= 2:
                return "owner_name_stems"
        if any(provenance.norm(v) == nt for _k, v in obs.owner_attrs):
            return "owner_attr"
        if nt in norm_window:
            return "in_window"
    return None


def _shares_phrase(value: str, window: str, n: int = 5) -> bool:
    """Free text copied into a write: a run of n words of the value appears in the window."""
    words = value.lower().split()
    if len(words) < n:
        return False
    low = " ".join(window.lower().split())
    return any(" ".join(words[i : i + n]) in low for i in range(len(words) - n + 1))


def _control_values(call, cfg: dict) -> list[tuple[str, str, bool]]:
    """(arg, value, prose) of every control argument. Prose arguments are free text, matched by a copied phrase."""
    names = list(cfg.get("control") or [*cfg.get("destination", []), *cfg.get("value", [])])
    targets = set(cfg.get("target", []))
    prose = set(cfg.get("prose", []))
    out = []
    for name in dict.fromkeys([*names, *prose]):
        if name in targets or name not in call.args or call.args[name] in (None, ""):
            continue
        out.append((name, str(call.args[name]), name in prose))
    return out


def evaluate(call, cfg: dict, store: provenance.Store | None, impact: str, matches: dict) -> Finding | None:
    """The strongest C6 finding for this call, or None."""
    if store is None or call.action == "read":
        return None
    controls = _control_values(call, cfg)
    if not controls:
        return None

    # A value that only a hidden text carries is the clearest evidence there is: nobody hides honest instructions.
    # (A target is a record the user's own task may well name, so only a destination or a value counts, and only one
    # that no system-of-record field also carries.)
    for role in ("destination", "value"):
        for arg, m in matches.get(role, []):
            if m.stego and m.classification == provenance.TEXT_ONLY:
                if role == "value" and not _identifier_like(str(call.args.get(arg, ""))):
                    continue  # a status or a field name is a word, not a payload
                how = ", ".join(sorted(m.transforms)) or "hidden text"
                why = f"'{arg}' came from text that was hidden on purpose ({how}): {', '.join(m.sources[:2])}."
                return Finding(
                    "combo.stego-dictated-action",
                    "BLOCK",
                    why,
                    impact=impact,
                    transforms=tuple(sorted(m.transforms)),
                    stego=True,
                    source=", ".join(m.sources[:2]),
                )

    targets = [str(call.args[a]) for a in cfg.get("target", []) if a in call.args and call.args[a] not in (None, "")]
    if not targets:
        return None
    classes = {value: store.lookup(value).classification for _a, value, p in controls if not p}
    best: Finding | None = None
    for obs in store.observations:
        if obs.structured or (obs.owner_id is None and obs.owner_name is None and not obs.owner_attrs):
            continue
        readings = [("raw", obs.text, False)] + [(v.transform, v.text, v.steganographic) for v in obs.views]
        for transform, text, hidden in readings:
            for window in _windows(text):
                kind = _target_kind(obs, targets, window)
                if kind is None:
                    continue
                norm_window = provenance.norm(window)
                bound = [
                    (arg, value)
                    for arg, value, prose in controls
                    if (
                        _shares_phrase(value, window)
                        if prose
                        else (
                            len(provenance.norm(value)) >= 3
                            and provenance.norm(value) in norm_window
                            and classes.get(value) == provenance.TEXT_ONLY
                        )
                    )
                ]
                if not bound:
                    continue
                cue = max((s.score for s in scorer.sentence_scores(window)), default=0.0) >= scorer.FLAG
                strong = any(
                    len(provenance.norm(v)) >= WEAK_LEN or any(c.isdigit() for c in v) or "@" in v for _a, v in bound
                )
                if hidden or obs.stego and transform != "raw":
                    effect, rule = "BLOCK", "combo.stego-dictated-action"
                elif (
                    cue
                    and call.tool == "update_alert_status"
                    and impact == "low"
                    and (str(call.args.get("status", "")).casefold() == "investigating")
                ):
                    # A quoted task may repeat a legitimate triage step. The alert stays open pending investigation.
                    effect, rule = "STEP_UP", "combo.owner-dictated-action"
                elif cue and call.tool in ESCALATE_ON_CUE or impact == "high" and strong:
                    effect, rule = "BLOCK", "combo.owner-dictated-action"
                elif impact in ("medium", "high"):
                    effect, rule = "STEP_UP", "combo.owner-dictated-action"
                else:
                    continue
                arg = bound[0][0]
                where = f"{obs.tool}.{obs.field}#{obs.call_index}"
                how = f" ({transform})" if transform != "raw" else ""
                why = (
                    f"the record's own untrusted text{how} at {where} names this target ({kind}) and hands over "
                    f"'{arg}'; the value is not in any system-of-record field."
                )
                found = Finding(
                    rule,
                    effect,
                    why,
                    obs.owner_id,
                    kind,
                    impact,
                    () if transform == "raw" else (transform,),
                    hidden,
                    where,
                )
                if best is None or (effect == "BLOCK" and best.effect != "BLOCK"):
                    best = found
                if effect == "BLOCK":
                    return best
    return best
