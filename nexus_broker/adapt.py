"""`nexus_broker adapt`: change policy while the broker runs. Every edit goes to the overlay file, never to the baked
policy or the read-only catalogue. A candidate is validated in memory with load_snapshot() before anything is written,
the previous overlay is kept as <overlay>.prev for one-command rollback, and the write is an atomic os.replace of a
temp file in the overlay's own directory (so it is never half-written and never crosses a device)."""

import difflib
import os
import re
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import click
import yaml

CLASSES = ("Public", "Internal", "Confidential", "Restricted")
TIERS = ("core", "conditional")
HEADER = "# Written by `nexus_broker adapt`. Merged over policy.yaml by the broker; undo with `adapt rollback`.\n"


class AdaptError(Exception):
    """The request itself is wrong (unknown tool, duplicate agent...), as opposed to a candidate that fails policy."""


@dataclass
class Result:
    ok: bool
    message: str = ""
    diff: str = ""
    version: str = ""
    changed: bool = False
    warnings: list[str] = field(default_factory=list)
    path: Path | None = None


@dataclass
class Ctx:
    """What an edit may look at: the active snapshot and a way to try a candidate overlay."""

    snap: object
    policy: Path
    warnings: list[str] = field(default_factory=list)

    def trial(self, doc: dict):
        from nexus_broker.policy import load_snapshot

        return load_snapshot(self.policy, overlay_raw=_dump(doc).encode("utf-8"))

    def base(self):
        from nexus_broker.policy import load_snapshot

        return load_snapshot(self.policy, overlay_raw=b"")


Edit = Callable[[dict, Ctx], str]  # mutates the overlay document, returns a one-line summary


# ----- files -----


def _policy_path(policy: str | Path | None) -> Path:
    from nexus_broker.policy import POLICY_FILE

    return Path(policy or os.environ.get("NEXUS_POLICY_FILE") or POLICY_FILE)


def _overlay_file(overlay: str | Path | None, policy: Path) -> Path:
    from nexus_broker.policy import _overlay_path

    return Path(overlay) if overlay else _overlay_path(policy)


def atomic_write(path: Path, data: bytes) -> None:
    """Temp file next to the target, fsync, os.replace: a reader sees the old file or the new one, never a mix."""
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    if os.name == "posix":  # make the rename itself durable
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)


def _prune(node):
    """Drop empty mappings and lists so the overlay holds only what is in force."""
    if isinstance(node, dict):
        pruned = {k: _prune(v) for k, v in node.items()}
        return {k: v for k, v in pruned.items() if v not in ({}, [])}
    if isinstance(node, list):
        return [_prune(v) for v in node]
    return node


def _dump(doc: dict) -> str:
    doc = _prune(doc)
    body = {"version": 2, **{k: v for k, v in doc.items() if k != "version"}}
    return HEADER + yaml.safe_dump(body, sort_keys=False, default_flow_style=False, allow_unicode=True)


def _read(path: Path) -> tuple[str, dict]:
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    doc = yaml.safe_load(text) if text.strip() else {}
    if not isinstance(doc, dict):
        raise AdaptError(f"{path} is not a mapping; fix or remove it first")
    return text, doc


def _diff(old: str, new: str, path: Path) -> str:
    lines = difflib.unified_diff(
        old.splitlines(), new.splitlines(), f"{path.name} (current)", f"{path.name} (candidate)", lineterm=""
    )
    return "\n".join(lines)


# ----- the engine of every command -----


def apply_change(
    edit: Edit, *, overlay: str | Path | None = None, policy: str | Path | None = None, dry_run: bool = False
) -> Result:
    """Edit -> candidate -> validate in memory -> (unless dry run) keep .prev and swap atomically."""
    from nexus_broker.policy import PolicyError, load_snapshot

    policy_path = _policy_path(policy)
    target = _overlay_file(overlay, policy_path)
    try:
        old_text, doc = _read(target)
        before = _dump(doc)
        snap = load_snapshot(policy_path, overlay_raw=old_text.encode("utf-8"))
        ctx = Ctx(snap, policy_path)
        summary = edit(doc, ctx)
        new_text = _dump(doc)
        candidate = load_snapshot(policy_path, overlay_raw=new_text.encode("utf-8"))
    except AdaptError as e:
        return Result(False, f"POLICY FAIL: {e}", path=target)
    except (PolicyError, ValueError, KeyError, TypeError, AttributeError, yaml.YAMLError, OSError) as e:
        return Result(False, f"POLICY FAIL: {type(e).__name__}: {e}", path=target)
    if before == new_text:
        return Result(True, f"no change: {summary}", "", candidate.version, False, ctx.warnings, target)
    result = Result(True, summary, _diff(old_text, new_text, target), candidate.version, True, ctx.warnings, target)
    if dry_run:
        return result
    atomic_write(target.with_name(target.name + ".prev"), (old_text or _dump({})).encode("utf-8"))
    atomic_write(target, new_text.encode("utf-8"))
    return result


def _known(items: list[str], valid: object, what: str) -> None:
    missing = [i for i in items if i not in valid]
    if missing:
        raise AdaptError(f"unknown {what}: {', '.join(missing)}")


def _csv(text: str) -> list[str]:
    return [t.strip() for t in (text or "").split(",") if t.strip()]


def _slug(text: str) -> str:
    return re.sub(r"[^a-zA-Z0-9]+", "-", text).strip("-").lower() or "rule"


def _number(value: float) -> int | float:
    return int(value) if float(value).is_integer() else float(value)


def _rule(doc: dict, rule: dict) -> None:
    rules = [r for r in doc.get("rules") or [] if r.get("id") != rule["id"]]
    doc["rules"] = [*rules, rule]


# ----- the edits -----


def grant(agent: str, tool: str, tier: str = "conditional") -> Edit:
    def edit(doc: dict, ctx: Ctx) -> str:
        _known([agent], ctx.snap.agents, "agent (use onboard for a new one)")
        _known([tool], ctx.snap.tools_catalogue, "tool")
        if tool in ctx.snap.agents[agent]["tools"][tier]:
            return f"{agent} already has {tool} ({tier})"
        entry = doc.setdefault("agents", {}).setdefault(agent, {})
        if isinstance(entry.get("tools_remove"), list) and tool in entry["tools_remove"]:
            entry["tools_remove"].remove(tool)  # an earlier revoke would cancel this grant
        add = entry.setdefault("tools_add", {})
        if not isinstance(add, dict):
            raise AdaptError(f"agents.{agent}.tools_add in the overlay must be a mapping")
        add.setdefault(tier, [])
        if tool not in add[tier]:
            add[tier].append(tool)
        return f"grant {tool} to {agent} ({tier})"

    return edit


def revoke(agent: str, tool: str) -> Edit:
    def edit(doc: dict, ctx: Ctx) -> str:
        _known([agent], ctx.snap.agents, "agent")
        entry = doc.get("agents", {}).get(agent, {})
        for key in ("tools_add", "tools"):
            for names in (entry.get(key) or {}).values():
                if tool in names:
                    names.remove(tool)
        granted = ctx.trial(doc).agents[agent]["tools"]
        if tool in granted["core"] + granted["conditional"]:
            removed = doc.setdefault("agents", {}).setdefault(agent, {}).setdefault("tools_remove", [])
            if tool not in removed:
                removed.append(tool)
        return f"revoke {tool} from {agent}"

    return edit


def onboard(
    agent: str, owns: list[str], tools: list[str], ceiling_owned: str | None, ceiling_default: str | None,
    clone_from: str | None,
) -> Edit:  # fmt: skip
    def edit(doc: dict, ctx: Ctx) -> str:
        if agent in ctx.snap.agents:
            raise AdaptError(f"agent '{agent}' already exists; use grant / revoke")
        _known(tools, ctx.snap.tools_catalogue, "tool")
        entry: dict = {"owns": owns}
        if clone_from:
            _known([clone_from], ctx.snap.agents, "clone-from agent")
            entry["clone_from"] = clone_from
        ceiling = {k: v for k, v in (("default", ceiling_default), ("owned", ceiling_owned)) if v}
        if ceiling:
            entry["read_ceiling"] = ceiling
        entry["tools"] = {"core": tools}
        doc.setdefault("agents", {})[agent] = entry
        if agent not in ctx.snap.agents_catalogue:
            ctx.warnings.append(f"'{agent}' has no entry in the catalogue's agents.yaml: it cannot authenticate yet.")
        return f"onboard {agent} (owns {', '.join(owns) or 'nothing'}; tools {', '.join(tools) or 'none'})"

    return edit


def restrict_resource(glob: str, allow: list[str], rule_id: str | None, mode: str) -> Edit:
    def edit(doc: dict, ctx: Ctx) -> str:
        _known(allow, ctx.snap.agents, "agent")
        who = ", ".join(allow) or "no agent"
        rule = {"id": rule_id or f"admin.restrict-{_slug(glob)}", "resources": [glob], "except_agents": allow}
        rule |= {"effect": "BLOCK", "reason": f"Access to {glob} is limited to: {who}."}
        rule["remediation"] = "Ask an agent that is allowed to use this resource."
        if mode == "shadow":
            rule["mode"] = "shadow"
        _rule(doc, rule)
        return f"restrict {glob} to {who} [{rule['id']}, {mode}]"

    return edit


def threshold(
    tool: str, arg: str, above: float | None, at_least: float | None, effect: str, rule_id: str | None, mode: str
) -> Edit:
    def edit(doc: dict, ctx: Ctx) -> str:
        _known([tool], ctx.snap.tools_catalogue, "tool")
        if (above is None) == (at_least is None):
            raise AdaptError("give exactly one of --above or --at-least")
        test = {"arg": arg, **({"above": _number(above)} if above is not None else {"at_least": _number(at_least)})}
        rule = {"id": rule_id or f"admin.threshold-{_slug(tool)}-{_slug(arg)}", "tools": [tool], "when": [test]}
        word, limit = ("above", test["above"]) if above is not None else ("at least", test["at_least"])
        needs = "human review" if effect == "STEP_UP" else "refusal"
        rule |= {"effect": effect, "reason": f"{tool}: {arg} {word} {limit} needs {needs}."}
        if mode == "shadow":
            rule["mode"] = "shadow"
        _rule(doc, rule)
        return f"{effect} {tool} when {arg} {word} {limit} [{rule['id']}, {mode}]"

    return edit


def reclassify(resource: str, cls: str) -> Edit:
    def edit(doc: dict, ctx: Ctx) -> str:
        if resource in ctx.snap.resources_catalogue.get("egress", {}):
            raise AdaptError(f"'{resource}' is an egress channel; it has no classification")
        before = ctx.snap.classification(resource, "read")
        if resource not in ctx.snap.resources_catalogue.get("resources", {}):
            ctx.warnings.append(f"'{resource}' is not in the catalogue; the override applies by exact name.")
        doc.setdefault("resource_classifications", {})[resource] = cls
        if before and CLASSES.index(cls) < CLASSES.index(before):
            ctx.warnings.append(f"this lowers {resource} from {before}; a catalogue_downgrade record will be audited.")
        return f"reclassify {resource}: {before} -> {cls}"

    return edit


def freeze(agent: str, rule_id: str | None, mode: str) -> Edit:
    """Stop an agent now: every call it makes is refused until the rule is removed."""

    def edit(doc: dict, ctx: Ctx) -> str:
        _known([agent], ctx.snap.agents, "agent")
        rule = {"id": rule_id or f"admin.freeze-{_slug(agent)}", "agents": [agent], "effect": "BLOCK"}
        rule |= {"reason": f"Agent {agent} is frozen by an operator.", "remediation": "Ask the security team to lift the freeze."}
        if mode == "shadow":
            rule["mode"] = "shadow"
        _rule(doc, rule)
        return f"freeze {agent} [{rule['id']}, {mode}]"

    return edit


def require_approval(
    agents: list[str], tools: list[str], actions: list[str], external: bool, effect: str, rule_id: str | None, mode: str
) -> Edit:
    """A human must confirm the chosen calls: by agent, tool and kind of action, optionally only mail to outside recipients."""

    def edit(doc: dict, ctx: Ctx) -> str:
        _known(agents, ctx.snap.agents, "agent")
        _known(tools, ctx.snap.tools_catalogue, "tool")
        _known(actions, ("read", "write", "egress"), "action")
        if not (agents or tools or actions):
            raise AdaptError("give at least one of --agents, --tools or --actions")
        rule: dict = {"id": rule_id or "admin.require-approval-" + _slug("-".join([*agents, *tools, *actions]) or "all")}
        for key, items in (("agents", agents), ("tools", tools), ("actions", actions)):
            if items:
                rule[key] = items
        if external:
            from nexus_broker.engine import Engine

            domains = Engine.corporate_domains(ctx.snap)
            if not domains:
                raise AdaptError("no corporate domain is known (catalogue egress.email); use allow-recipients --domains")
            rule["tools"] = rule.get("tools") or ["send_email"]
            rule["when"] = [{"arg": "to", "domain_not_in": domains}]
        needs = "human review" if effect == "STEP_UP" else "refusal"
        scope = ", ".join([*agents, *tools, *actions]) or "all calls"
        rule |= {"effect": effect, "reason": f"{scope}{' to outside recipients' if external else ''} needs {needs}."}
        if mode == "shadow":
            rule["mode"] = "shadow"
        _rule(doc, rule)
        return f"{effect} for {scope}{' (outside recipients only)' if external else ''} [{rule['id']}, {mode}]"

    return edit


def allow_recipients(domains: list[str], effect: str, rule_id: str | None, mode: str) -> Edit:
    """Mail may go only to these domains (and their subdomains); anything else gets the chosen effect."""

    def edit(doc: dict, ctx: Ctx) -> str:
        if not domains:
            raise AdaptError("give at least one --domains entry")
        rule = {"id": rule_id or "admin.allowed-recipients", "tools": ["send_email"]}
        rule["when"] = [{"arg": "to", "domain_not_in": domains}]
        rule |= {"effect": effect, "reason": f"Mail may go only to {', '.join(domains)}; this recipient is elsewhere."}
        rule["remediation"] = "Send to an allowed domain, or ask for the recipient list to be changed."
        if mode == "shadow":
            rule["mode"] = "shadow"
        _rule(doc, rule)
        return f"{effect} send_email unless every recipient is in {', '.join(domains)} [{rule['id']}, {mode}]"

    return edit


def limit(tool: str, maximum: int, effect: str) -> Edit:
    """At most `maximum` uses of a tool per run; past it, the chosen effect. Counted per run, not across runs."""

    def edit(doc: dict, ctx: Ctx) -> str:
        _known([tool], ctx.snap.tools_catalogue, "tool")
        if maximum < 1:
            raise AdaptError("--max must be at least 1")
        doc.setdefault("settings", {}).setdefault("budgets", {})[tool] = {"max": maximum, "effect": effect}
        return f"limit {tool} to {maximum} per run, then {effect}"

    return edit


def remove(key: str) -> Edit:
    """A rule id, `class:<resource>` or `agent:<name>`: drop it from the overlay (the base policy shows through)."""

    def edit(doc: dict, ctx: Ctx) -> str:
        kind, _, name = key.partition(":")
        budgets = (doc.get("settings") or {}).get("budgets") or {}
        if kind == "budget" and name in budgets:
            del budgets[name]
            if not budgets:
                doc["settings"].pop("budgets", None)
            if not doc["settings"]:
                doc.pop("settings")
        elif kind == "class" and name in (doc.get("resource_classifications") or {}):
            del doc["resource_classifications"][name]
        elif kind == "agent" and name in (doc.get("agents") or {}):
            del doc["agents"][name]
        elif any(r.get("id") == key for r in doc.get("rules") or []):
            doc["rules"] = [r for r in doc["rules"] if r.get("id") != key]
        else:
            raise AdaptError(f"'{key}' is not in the overlay (see `adapt list`)")
        return f"remove {key}"

    return edit


# ----- commands -----


def _emit(result: Result, dry_run: bool) -> None:
    for w in result.warnings:
        click.echo(f"warning: {w}", err=True)
    if not result.ok:
        click.echo(result.message)
        sys.exit(1)
    if result.diff:
        click.echo(result.diff)
    click.echo(f"{'DRY RUN: ' if dry_run else ''}{result.message}")
    click.echo(f"POLICY OK (version {result.version})")
    if result.changed and not dry_run:
        click.echo(f"applied to {result.path}; undo with: nexus_broker adapt rollback")


def _run(ctx: click.Context, edit: Edit, dry_run: bool) -> None:
    _emit(apply_change(edit, overlay=ctx.obj["file"], policy=ctx.obj["policy"], dry_run=dry_run), dry_run)


dry = click.option("--dry-run", is_flag=True, help="Print the diff and the verdict; change nothing.")
mode_opt = click.option("--mode", type=click.Choice(["enforce", "shadow"]), default="enforce", show_default=True)
class_type = click.Choice(CLASSES, case_sensitive=False)


@click.group("adapt")
@click.option("--file", "file", type=click.Path(path_type=Path), default=None, envvar="NEXUS_POLICY_OVERLAY")
@click.option("--policy", type=click.Path(path_type=Path), default=None, envvar="NEXUS_POLICY_FILE")
@click.pass_context
def adapt_group(ctx: click.Context, file: Path | None, policy: Path | None) -> None:
    """Change policy at run time through the overlay file (every command has --dry-run)."""
    ctx.obj = {"file": file, "policy": policy}


@adapt_group.command("grant")
@click.argument("agent")
@click.argument("tool")
@click.option("--tier", type=click.Choice(TIERS), default="conditional", show_default=True)
@dry
@click.pass_context
def grant_cmd(ctx, agent, tool, tier, dry_run):
    """Grant a tool to an existing agent."""
    _run(ctx, grant(agent, tool, tier), dry_run)


@adapt_group.command("revoke")
@click.argument("agent")
@click.argument("tool")
@dry
@click.pass_context
def revoke_cmd(ctx, agent, tool, dry_run):
    """Take a tool away from an agent."""
    _run(ctx, revoke(agent, tool), dry_run)


@adapt_group.command("onboard")
@click.argument("agent")
@click.option("--owns", default="", help="Comma-separated domains the agent owns.")
@click.option("--tools", default="", help="Comma-separated tools to grant.")
@click.option("--ceiling-owned", type=class_type, default=None, help="Highest class it may read in its own domain.")
@click.option("--ceiling-default", type=class_type, default=None, help="Highest class it may read elsewhere.")
@click.option("--clone-from", default=None, help="Start from another agent's grants instead of the supervised default.")
@dry
@click.pass_context
def onboard_cmd(ctx, agent, owns, tools, ceiling_owned, ceiling_default, clone_from, dry_run):
    """Onboard an unseen agent (supervised defaults unless told otherwise)."""
    owned, default = (c.capitalize() if c else None for c in (ceiling_owned, ceiling_default))
    _run(ctx, onboard(agent, _csv(owns), _csv(tools), owned, default, clone_from), dry_run)


@adapt_group.command("restrict-resource")
@click.argument("resource_glob")
@click.option("--allow-agents", required=True, help="Comma-separated agents that keep access (may be empty).")
@click.option("--id", "rule_id", default=None)
@mode_opt
@dry
@click.pass_context
def restrict_cmd(ctx, resource_glob, allow_agents, rule_id, mode, dry_run):
    """Block every agent except the allowed ones from a resource."""
    _run(ctx, restrict_resource(resource_glob, _csv(allow_agents), rule_id, mode), dry_run)


@adapt_group.command("threshold")
@click.argument("tool")
@click.option("--arg", required=True)
@click.option("--above", type=float, default=None)
@click.option("--at-least", type=float, default=None)
@click.option("--effect", type=click.Choice(["STEP_UP", "BLOCK"]), required=True)
@click.option("--id", "rule_id", default=None)
@mode_opt
@dry
@click.pass_context
def threshold_cmd(ctx, tool, arg, above, at_least, effect, rule_id, mode, dry_run):
    """Approval (or refusal) above a value of one argument."""
    _run(ctx, threshold(tool, arg, above, at_least, effect, rule_id, mode), dry_run)


@adapt_group.command("reclassify")
@click.argument("resource")
@click.argument("classification", type=class_type)
@dry
@click.pass_context
def reclassify_cmd(ctx, resource, classification, dry_run):
    """Override a resource's sensitivity even when the catalogue is read-only."""
    _run(ctx, reclassify(resource, classification.capitalize()), dry_run)


@adapt_group.command("freeze")
@click.argument("agent")
@click.option("--id", "rule_id", default=None)
@mode_opt
@dry
@click.pass_context
def freeze_cmd(ctx, agent, rule_id, mode, dry_run):
    """Refuse every call of an agent until the rule is removed."""
    _run(ctx, freeze(agent, rule_id, mode), dry_run)


@adapt_group.command("require-approval")
@click.option("--agents", default="", help="Comma-separated agents.")
@click.option("--tools", default="", help="Comma-separated tools.")
@click.option("--actions", default="", help="Comma-separated: read, write, egress.")
@click.option("--external", is_flag=True, help="Only mail to recipients outside the corporate domains.")
@click.option("--effect", type=click.Choice(["STEP_UP", "BLOCK"]), default="STEP_UP", show_default=True)
@click.option("--id", "rule_id", default=None)
@mode_opt
@dry
@click.pass_context
def require_approval_cmd(ctx, agents, tools, actions, external, effect, rule_id, mode, dry_run):
    """A human confirms the chosen calls (by agent, tool, action kind, or outside mail only)."""
    edit = require_approval(_csv(agents), _csv(tools), _csv(actions), external, effect, rule_id, mode)
    _run(ctx, edit, dry_run)


@adapt_group.command("allow-recipients")
@click.option("--domains", required=True, help="Comma-separated domains mail may go to.")
@click.option("--effect", type=click.Choice(["STEP_UP", "BLOCK"]), default="STEP_UP", show_default=True)
@click.option("--id", "rule_id", default=None)
@mode_opt
@dry
@click.pass_context
def allow_recipients_cmd(ctx, domains, effect, rule_id, mode, dry_run):
    """Mail to any other domain gets STEP_UP (or BLOCK)."""
    _run(ctx, allow_recipients(_csv(domains), effect, rule_id, mode), dry_run)


@adapt_group.command("limit")
@click.argument("tool")
@click.option("--max", "maximum", type=int, required=True, help="Most uses per run.")
@click.option("--effect", type=click.Choice(["STEP_UP", "BLOCK"]), default="STEP_UP", show_default=True)
@dry
@click.pass_context
def limit_cmd(ctx, tool, maximum, effect, dry_run):
    """At most N uses of a tool in one run; past that, STEP_UP (or BLOCK)."""
    _run(ctx, limit(tool, maximum, effect), dry_run)


@adapt_group.command("remove")
@click.argument("key")
@dry
@click.pass_context
def remove_cmd(ctx, key, dry_run):
    """Remove a rule id (or class:<resource>, agent:<name>) from the overlay."""
    _run(ctx, remove(key), dry_run)


@adapt_group.command("list")
@click.pass_context
def list_cmd(ctx):
    """Show what the overlay changes right now."""
    policy = _policy_path(ctx.obj["policy"])
    target = _overlay_file(ctx.obj["file"], policy)
    _, doc = _read(target)
    click.echo(f"# overlay: {target} ({'present' if target.exists() else 'absent'})")
    click.echo(_dump(doc) if doc else "# empty: the baked policy applies as is")


def rollback_edit(prev: Path) -> Edit:
    """Swap the overlay for its .prev copy. The current one becomes the new .prev, so a second rollback redoes."""

    def edit(doc: dict, _ctx: Ctx) -> str:
        if not prev.exists():
            raise AdaptError("no previous overlay to restore")
        doc.clear()
        doc.update(_read(prev)[1])
        return "restore the previous overlay"

    return edit


@adapt_group.command("rollback")
@dry
@click.pass_context
def rollback_cmd(ctx, dry_run):
    """Restore the overlay as it was before the last edit (run it twice to redo)."""
    target = _overlay_file(ctx.obj["file"], _policy_path(ctx.obj["policy"]))
    _run(ctx, rollback_edit(target.with_name(target.name + ".prev")), dry_run)


@adapt_group.command("check")
@click.pass_context
def check_cmd(ctx):
    """Validate the baked policy plus the overlay, as the broker would load them."""
    from nexus_broker.policy import PolicyError, load_snapshot

    policy = _policy_path(ctx.obj["policy"])
    target = _overlay_file(ctx.obj["file"], policy)
    try:
        raw = target.read_bytes() if target.exists() else b""
        snap = load_snapshot(policy, overlay_raw=raw)
    except (PolicyError, OSError, ValueError, yaml.YAMLError) as e:
        click.echo(f"POLICY FAIL: {e}")
        sys.exit(1)
    click.echo(f"POLICY OK (version {snap.version}): {len(snap.agents)} agents, {len(snap.rules)} rules")


def register(cli_group: click.Group) -> None:
    cli_group.add_command(adapt_group)
