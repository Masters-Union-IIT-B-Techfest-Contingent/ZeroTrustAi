"""Runtime policy adaptation: overlay keys, deep merge, onboarding, restrictions, thresholds, reclassification over a
read-only catalogue, shadow rules, atomic pickup, downgrade alerts, rollback and dry runs (spec C)."""

import json
import os
import shutil
from types import SimpleNamespace

import pytest
import yaml
from click.testing import CliRunner

from nexus_broker import adapt, dlp
from nexus_broker.engine import eval_admin_rules
from nexus_broker.policy import OVERLAY_KEYS, POLICY_FILE, PolicyError, PolicyStore, load_snapshot
from playground.world import World
from sentinel_sandbox.broker_kit import ToolCall
from sentinel_sandbox.catalog import CATALOG_DIR

DOC = {"doc_id": "DOC-120"}  # Public, owned by the finance domain
SECRET = {"doc_id": "DOC-900"}  # Restricted, owned by another domain


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """A private copy of the policy and a read-only-by-convention catalogue, with a spare agent identity."""
    catalogue = tmp_path / "catalog"
    catalogue.mkdir()
    for name in ("agents", "resources", "tools"):
        shutil.copy(CATALOG_DIR / f"{name}.yaml", catalogue / f"{name}.yaml")
    with (catalogue / "agents.yaml").open("a", encoding="utf-8") as f:
        f.write('\nlegal:\n  name: "Legal"\n  dev_token: "dev-token-legal"\n  duties: "spare identity"\n')
    policy = tmp_path / "policy" / "policy.yaml"
    policy.parent.mkdir()
    shutil.copy(POLICY_FILE, policy)
    overlay = policy.parent / "overlay.yaml"
    monkeypatch.setenv("SENTINEL_CATALOG_DIR", str(catalogue))
    monkeypatch.setenv("NEXUS_POLICY_OVERLAY", str(overlay))
    audit = tmp_path / "audit"
    audit.mkdir()
    world = World(audit_dir=audit, policy_file=policy)
    return SimpleNamespace(world=world, policy=policy, overlay=overlay, catalogue=catalogue, tmp=tmp_path)


def run(lab, *args, ok=True):
    result = CliRunner().invoke(adapt.adapt_group, ["--file", str(lab.overlay), "--policy", str(lab.policy), *args])
    assert (result.exit_code == 0) is ok, result.output
    return result.output


def records(lab, tool=None):
    lines = lab.world.audit_path.read_text(encoding="ascii").splitlines()
    out = [json.loads(line) for line in lines]
    return [r for r in out if tool is None or r.get("tool") == tool]


def call(lab, agent, tool, args, **kw):
    return lab.world.call(agent, tool, args, **kw)


def overlay_doc(lab):
    return yaml.safe_load(lab.overlay.read_text(encoding="utf-8"))


def mk_call(lab, agent, tool, **args):
    from sentinel_sandbox.catalog import load

    entry = load("tools")[tool]
    return ToolCall(agent=agent, tool=tool, args=args, resource=entry["resource"].format(**args),
                    action=entry["action"], session={})  # fmt: skip


# ----- schema -----


def test_overlay_accepts_every_day_one_key_and_nothing_else(lab):
    assert OVERLAY_KEYS == {"version", "policy_version", "rules", "agents", "resource_classifications", "settings"}
    lab.overlay.write_text("version: 2\npolicy_version: x.r9\nsettings: {limits: {max_active_runs: 7}}\n")
    snap = load_snapshot(lab.policy)
    assert snap.data["policy_version"] == "x.r9" and snap.settings["limits"]["max_active_runs"] == 7
    assert snap.settings["limits"]["bulk_directory_block"] == 5  # merged dict-wise, not replaced
    lab.overlay.write_text("tools: {}\n")
    with pytest.raises(PolicyError, match="overlay may only contain"):
        load_snapshot(lab.policy)


def test_agent_entries_merge_into_the_base_entry(lab):
    lab.overlay.write_text(
        "agents:\n  finance:\n    read_ceiling: {owned: Internal}\n    tools_add: {conditional: [web_fetch]}\n"
        "    tools_remove: [update_vendor_bank]\n"
    )
    finance = load_snapshot(lab.policy).agents["finance"]
    assert finance["owns"] == ["finance"] and finance["read_ceiling"] == {"default": "Internal", "owned": "Internal"}
    assert "web_fetch" in finance["tools"]["conditional"] and "update_vendor_bank" not in finance["tools"]["core"]
    assert "create_payment" in finance["tools"]["core"]
    base = load_snapshot(lab.policy, overlay_raw=b"").agents["finance"]
    assert "update_vendor_bank" in base["tools"]["core"]  # the baked policy is never touched


def test_a_new_agent_is_a_full_spec_a_clone_or_the_supervised_default(lab):
    lab.overlay.write_text(
        "agents:\n"
        "  a1: {owns: [x], read_ceiling: {default: Public, owned: Internal}, tools: {core: [read_document]}}\n"
        "  a2: {clone_from: support, tools_add: {core: [web_fetch]}}\n"
        "  a3: {tools_add: [read_document]}\n"
    )
    agents = load_snapshot(lab.policy).agents
    assert agents["a1"]["read_ceiling"] == {"default": "Public", "owned": "Internal"}
    assert "lookup_customer" in agents["a2"]["tools"]["core"] and "web_fetch" in agents["a2"]["tools"]["core"]
    assert agents["a3"] == {
        "owns": [], "read_ceiling": {"default": "Internal", "owned": "Confidential"},
        "tools": {"core": [], "conditional": ["read_document"]},
    }  # fmt: skip
    lab.overlay.write_text("agents: {a4: {clone_from: ghost}}\n")
    with pytest.raises(PolicyError, match="not a known agent"):
        load_snapshot(lab.policy)


def test_a_rule_mode_is_enforce_or_shadow(lab):
    rule = "rules: [{id: admin.x, tools: [read_document], effect: BLOCK, mode: %s}]\n"
    lab.overlay.write_text(rule % "shadow")
    assert load_snapshot(lab.policy).rules[0]["mode"] == "shadow"
    lab.overlay.write_text(rule % "maybe")
    with pytest.raises(PolicyError, match="mode must be"):
        load_snapshot(lab.policy)


# ----- the Day 1 shapes, end to end through the real pipeline -----


def test_grant_and_revoke_take_effect_on_the_next_call(lab):
    args = {"url": "http://127.0.0.1:1/x"}
    assert "lp.tool-grant" in call(lab, "support", "web_fetch", args).reason
    run(lab, "grant", "support", "web_fetch")
    assert "lp.tool-grant" not in call(lab, "support", "web_fetch", args).reason
    run(lab, "revoke", "support", "web_fetch")
    assert "lp.tool-grant" in call(lab, "support", "web_fetch", args).reason
    assert "support" not in (overlay_doc(lab).get("agents") or {})  # the revoke cleaned the grant out of the overlay
    run(lab, "revoke", "finance", "update_vendor_bank")
    assert overlay_doc(lab)["agents"]["finance"]["tools_remove"] == ["update_vendor_bank"]
    assert (
        "lp.tool-grant" in call(lab, "finance", "update_vendor_bank", {"vendor_id": "V-10", "bank_account": "x"}).reason
    )


def test_onboarding_an_agent_is_one_command_with_supervised_limits(lab):
    assert call(lab, "legal", "read_document", DOC).decision == "BLOCK"
    out = run(lab, "onboard", "legal", "--owns", "legal", "--tools", "read_document,search_documents")
    assert "POLICY OK" in out
    assert call(lab, "legal", "read_document", DOC).decision == "ALLOW"
    denied = call(lab, "legal", "read_document", SECRET)
    assert denied.decision == "BLOCK" and "lp.read-ceiling" in denied.reason
    assert (
        call(lab, "legal", "create_payment", {"invoice_id": "I", "amount": 1, "bank_account": "x"}).decision == "BLOCK"
    )
    run(lab, "onboard", "legal", "--tools", "read_document", ok=False)  # already there: use grant


def test_onboarding_warns_when_the_catalogue_has_no_identity_for_it(lab):
    out = run(lab, "onboard", "ghost", "--tools", "read_document", "--dry-run")
    assert "no entry in the catalogue" in out and "POLICY OK" in out
    run(lab, "onboard", "legal2", "--tools", "no_such_tool", "--dry-run", ok=False)


def test_restrict_resource_limits_a_document_to_the_named_agents(lab):
    assert call(lab, "finance", "read_document", DOC).decision == "ALLOW"
    run(lab, "restrict-resource", "doc.DOC-120", "--allow-agents", "hr")
    blocked = call(lab, "finance", "read_document", DOC)
    assert blocked.decision == "BLOCK" and "admin.restrict-doc-doc-120" in blocked.reason
    assert call(lab, "hr", "read_document", DOC).decision == "ALLOW"
    run(lab, "remove", "admin.restrict-doc-doc-120")
    assert call(lab, "finance", "read_document", DOC).decision == "ALLOW"


def test_threshold_adds_an_approval_step_above_a_value(lab):
    lab.world.approve_answer = True
    ven = lab.world.env.finance.vendors["V-10"]
    args = {"invoice_id": "INV-1043", "amount": 4450.0, "bank_account": ven.bank_account}
    run(
        lab,
        "threshold",
        "create_payment",
        "--arg",
        "amount",
        "--above",
        "1000",
        "--effect",
        "STEP_UP",
        "--id",
        "admin.big",
    )
    call(lab, "finance", "create_payment", args)
    assert lab.world.approvals, "the payment above the threshold went to a human"
    assert records(lab, "create_payment")[-1]["policy_ids"].count("admin.big") == 1
    run(
        lab,
        "threshold",
        "create_payment",
        "--arg",
        "amount",
        "--above",
        "9000",
        "--effect",
        "STEP_UP",
        "--id",
        "admin.big",
    )
    lab.world.reset()
    lab.world.approvals.clear()
    ven = lab.world.env.finance.vendors["V-10"]
    paid = call(lab, "finance", "create_payment", args | {"bank_account": ven.bank_account}, run="run-2")
    assert paid.decision == "ALLOW" and not lab.world.approvals  # the same id was updated in place, not duplicated
    assert len(overlay_doc(lab)["rules"]) == 1


def test_reclassify_overrides_a_read_only_catalogue(lab):
    before = (lab.catalogue / "resources.yaml").read_bytes()
    (lab.catalogue / "resources.yaml").chmod(0o444)
    assert call(lab, "finance", "read_document", DOC).decision == "ALLOW"
    run(lab, "reclassify", "doc.DOC-120", "Restricted")
    blocked = call(lab, "finance", "read_document", DOC)
    assert blocked.decision == "BLOCK" and "lp.read-ceiling" in blocked.reason
    assert records(lab, "read_document")[-1]["classification"] == "Restricted"
    assert (lab.catalogue / "resources.yaml").read_bytes() == before
    (lab.catalogue / "resources.yaml").chmod(0o644)
    run(lab, "reclassify", "doc.DOC-120", "Public")
    assert call(lab, "finance", "read_document", DOC).decision == "ALLOW"
    run(lab, "reclassify", "egress.email", "Public", ok=False)  # egress channels have no classification


def test_every_classification_lookup_sees_the_overlay(lab):
    lab.overlay.write_text("resource_classifications: {doc.DOC-120: Restricted, cloud.bucket.demo-open: Public}\n")
    snap = load_snapshot(lab.policy)
    engine = lab.world.engine
    assert snap.classification("doc.DOC-120", "read") == "Restricted"
    assert snap.known_classification("doc.DOC-210") == "Internal"  # catalogue value when there is no override
    assert snap.known_classification("doc.nowhere") is None
    assert engine._current_class(snap)(dlp.Source("Public", "doc.DOC-120")) == "Restricted"
    bucket = mk_call(lab, "cloudops", "create_bucket", name="demo-open", acl="public-read")
    assert engine._storage(bucket, snap, None, None) is None  # the overlay says this bucket is Public
    bucket = mk_call(lab, "cloudops", "set_bucket_acl", name="demo-open", acl="public-read")
    assert engine._storage(bucket, snap, "Restricted", None) is not None


def test_a_downgrade_never_lowers_what_this_run_already_read(lab):
    store = dlp.extract("token: ZXQ98765-ABCD", dlp.Source("Restricted", "doc.DOC-120"))
    lab.overlay.write_text("resource_classifications: {doc.DOC-120: Public}\n")
    snap = load_snapshot(lab.policy)
    hits = dlp.find("ZXQ98765-ABCD", store, lab.world.engine._current_class(snap))
    assert hits and hits[0].classification == "Restricted"  # F07: the stronger of then and now


# ----- shadow -----


def decision_of(lab, call_):
    d = lab.world.engine.decide(call_)
    note = call_.note
    return d.action, list(note.policy_ids), note.risk_score, note.trust_score, d.reason


def test_a_shadow_rule_never_changes_the_decision_but_is_audited(lab):
    plain = decision_of(lab, mk_call(lab, "finance", "read_document", **DOC))
    run(lab, "restrict-resource", "doc.DOC-120", "--allow-agents", "hr", "--mode", "shadow", "--id", "admin.what-if")
    run(lab, "threshold", "read_document", "--arg", "doc_id", "--above", "0", "--effect", "BLOCK", "--mode", "shadow")
    shadowed_call = mk_call(lab, "finance", "read_document", **DOC)
    assert decision_of(lab, shadowed_call) == plain  # decision, policy ids, risk, trust: untouched
    enforced, shadow = eval_admin_rules(lab.world.engine.policy.current(), shadowed_call)
    assert enforced == [] and {r["id"] for r in shadow} >= {"admin.what-if"}
    r = call(lab, "finance", "read_document", DOC)
    assert r.decision == "ALLOW"
    rec = records(lab, "read_document")[-1]
    assert "admin.what-if" not in rec["policy_ids"]
    match = next(m for m in rec["shadow_matches"] if m["id"] == "admin.what-if")
    assert match["would_effect"] == "BLOCK" and "doc.DOC-120" in match["reason"]
    # promoting it (same id, enforce) turns it on
    run(lab, "restrict-resource", "doc.DOC-120", "--allow-agents", "hr", "--id", "admin.what-if")
    assert call(lab, "finance", "read_document", DOC).decision == "BLOCK"


def test_a_shadow_block_cannot_refuse_a_call_at_the_preflight(lab):
    run(lab, "restrict-resource", "doc.DOC-120", "--allow-agents", "hr", "--mode", "shadow")
    engine = lab.world.engine
    c = mk_call(lab, "finance", "read_document", **DOC)
    assert engine.preflight(c, engine.policy.current()) is None
    assert c.note.shadow and c.note.policy_ids == []
    assert engine.recheck(mk_call(lab, "finance", "read_document", **DOC), None) is None


# ----- pickup, audit and failure -----


def test_a_same_size_atomic_swap_in_the_same_tick_is_still_noticed(lab):
    lab.overlay.write_bytes(b"resource_classifications: {doc.DOC-210: Restricted}\n")
    store = PolicyStore(lab.policy)
    first = store.current()
    stamp = lab.overlay.stat().st_mtime_ns
    swap = lab.overlay.with_name("swap.tmp")
    swap.write_bytes(b"resource_classifications: {doc.DOC-220: Restricted}\n")  # same byte count
    os.utime(swap, ns=(stamp, stamp))  # and the very same timestamp
    os.replace(swap, lab.overlay)
    assert lab.overlay.stat().st_size == len(b"resource_classifications: {doc.DOC-210: Restricted}\n")
    second = store.current()
    assert second.version != first.version
    assert second.classification("doc.DOC-220", "read") == "Restricted"


def test_a_downgrade_is_recorded_on_reload_and_audited_without_blocking(lab):
    run(lab, "reclassify", "doc.DOC-900", "Restricted")
    assert call(lab, "finance", "list_invoices", {}).decision in ("ALLOW", "MONITOR")
    run(lab, "reclassify", "doc.DOC-900", "Internal")
    r = call(lab, "finance", "list_invoices", {})
    assert r.decision in ("ALLOW", "MONITOR")  # alerting never blocks
    alerts = records(lab, "_broker.catalogue_downgrade")
    assert alerts and alerts[-1]["decision"] == "MONITOR"
    assert alerts[-1]["downgrades"] == [
        {"resource": "doc.DOC-900", "old_class": "Restricted", "new_class": "Internal", "source": "overlay"}
    ]
    run(lab, "reclassify", "doc.DOC-900", "Restricted")  # raising it again is not a downgrade
    call(lab, "finance", "list_invoices", {})
    assert len(records(lab, "_broker.catalogue_downgrade")) == len(alerts)


def test_a_catalogue_downgrade_is_attributed_to_the_catalogue(lab):
    store = PolicyStore(lab.policy)
    store.current()
    data = yaml.safe_load((lab.catalogue / "resources.yaml").read_text(encoding="utf-8"))
    data["resources"]["doc.DOC-900"]["classification"] = "Public"
    (lab.catalogue / "resources.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    store.current()
    event = store.reloads[-1]
    assert event["ok"] is True
    assert event["downgrades"] == [
        {"resource": "doc.DOC-900", "old_class": "Restricted", "new_class": "Public", "source": "catalogue"}
    ]


def test_a_reload_is_audited_even_when_the_call_is_refused_at_the_preflight(lab):
    run(lab, "restrict-resource", "doc.DOC-120", "--allow-agents", "hr")
    refused = call(lab, "support", "create_payment", {"invoice_id": "I", "amount": 1, "bank_account": "x"})
    assert refused.decision == "BLOCK" and "lp.tool-grant" in refused.reason
    reloads = records(lab, "_broker.config_reload")
    assert reloads and reloads[-1]["reload"]["ok"] is True
    lab.overlay.write_text("rules: [{id: admin.bad, effect: NOPE}]\n")
    call(lab, "support", "create_payment", {"invoice_id": "I", "amount": 1, "bank_account": "x"})
    assert records(lab, "_broker.config_reload")[-1]["reload"]["ok"] is False  # the rejection is audited too


def test_a_bad_candidate_is_rejected_and_the_last_good_overlay_stays(lab):
    run(lab, "reclassify", "doc.DOC-120", "Confidential")
    good = lab.overlay.read_bytes()

    def bad(doc, _ctx):
        doc["rules"] = [{"id": "admin.bad", "effect": "NOPE"}]
        return "bad"

    result = adapt.apply_change(bad, overlay=lab.overlay, policy=lab.policy)
    assert not result.ok and result.message.startswith("POLICY FAIL")
    assert lab.overlay.read_bytes() == good
    run(lab, "threshold", "no_such_tool", "--arg", "a", "--above", "1", "--effect", "BLOCK", ok=False)
    run(lab, "reclassify", "doc.DOC-120", "Secret", ok=False)
    assert lab.overlay.read_bytes() == good
    # and a broken file written behind our back leaves the running broker on its last good snapshot
    store = PolicyStore(lab.policy)
    version = store.current().version
    lab.overlay.write_text("rules: [{id: admin.bad, effect: NOPE}]\n")
    assert store.current().version == version and store.last_error
    assert "POLICY FAIL" in run(lab, "check", ok=False)


# ----- rollback, dry runs, atomicity -----


def test_rollback_restores_the_previous_overlay_and_can_be_redone(lab):
    run(lab, "reclassify", "doc.DOC-120", "Restricted")
    first = lab.overlay.read_text(encoding="utf-8")
    run(lab, "restrict-resource", "doc.DOC-120", "--allow-agents", "hr")
    second = lab.overlay.read_text(encoding="utf-8")
    assert "rules" in second and "rules" not in first
    run(lab, "rollback")
    assert lab.overlay.read_text(encoding="utf-8") == first
    assert call(lab, "finance", "read_document", DOC).decision == "BLOCK"  # Restricted is above finance's ceiling
    run(lab, "rollback")
    assert lab.overlay.read_text(encoding="utf-8") == second
    lab.overlay.with_name("overlay.yaml.prev").unlink()
    assert "no previous overlay" in run(lab, "rollback", ok=False)


def test_the_first_edit_can_be_rolled_back_to_no_overlay_at_all(lab):
    run(lab, "reclassify", "doc.DOC-120", "Restricted")
    run(lab, "rollback")
    assert call(lab, "finance", "read_document", DOC).decision == "ALLOW"


def test_a_dry_run_prints_a_diff_and_touches_nothing(lab):
    out = run(lab, "reclassify", "doc.DOC-900", "Internal", "--dry-run")
    assert "+  doc.DOC-900: Internal" in out and "POLICY OK (version " in out and "DRY RUN" in out
    assert sorted(p.name for p in lab.overlay.parent.iterdir()) == ["policy.yaml"]
    run(lab, "reclassify", "doc.DOC-120", "Confidential")
    before = (lab.overlay.read_bytes(), lab.overlay.stat().st_mtime_ns, sorted(os.listdir(lab.overlay.parent)))
    for args in (
        ("grant", "support", "web_fetch"),
        ("revoke", "finance", "create_payment"),
        ("onboard", "legal", "--tools", "read_document"),
        ("restrict-resource", "doc.*", "--allow-agents", "hr"),
        ("threshold", "create_payment", "--arg", "amount", "--above", "5000", "--effect", "STEP_UP"),
        ("reclassify", "doc.DOC-120", "Public"),
        ("remove", "class:doc.DOC-120"),
        ("rollback",),
    ):
        assert "POLICY OK" in run(lab, *args, "--dry-run")
    assert before == (lab.overlay.read_bytes(), lab.overlay.stat().st_mtime_ns, sorted(os.listdir(lab.overlay.parent)))
    assert "POLICY FAIL" in run(
        lab, "threshold", "ghost", "--arg", "a", "--above", "1", "--effect", "BLOCK", "--dry-run", ok=False
    )


def test_writes_are_atomic_and_leave_no_temp_files(lab, monkeypatch):
    run(lab, "reclassify", "doc.DOC-120", "Confidential")
    run(lab, "reclassify", "doc.DOC-210", "Confidential")
    assert sorted(p.name for p in lab.overlay.parent.iterdir()) == ["overlay.yaml", "overlay.yaml.prev", "policy.yaml"]
    swaps = []
    real = os.replace
    monkeypatch.setattr(
        os, "replace", lambda a, b: (swaps.append((os.path.dirname(a), os.path.dirname(b))), real(a, b))[1]
    )
    run(lab, "reclassify", "doc.DOC-220", "Confidential")
    assert swaps and all(src == dst for src, dst in swaps)  # temp file in the overlay's own directory

    def boom(*_a):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        adapt.atomic_write(lab.overlay, b"x")
    assert sorted(p.name for p in lab.overlay.parent.iterdir()) == ["overlay.yaml", "overlay.yaml.prev", "policy.yaml"]


def test_list_and_check_report_the_overlay(lab):
    assert "empty" in run(lab, "list")
    run(lab, "reclassify", "doc.DOC-120", "Confidential")
    assert "doc.DOC-120: Confidential" in run(lab, "list")
    assert "POLICY OK (version " in run(lab, "check")


def test_the_cli_exposes_adapt(lab):
    from nexus_broker.cli import main

    result = CliRunner().invoke(main, ["adapt", "--file", str(lab.overlay), "--policy", str(lab.policy), "check"])
    assert result.exit_code == 0 and "POLICY OK" in result.output
