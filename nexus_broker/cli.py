"""Command line: serve the broker, verify, export and view the audit log, check a policy file (DESIGN 3.2)."""

import asyncio
import os
import sys
from pathlib import Path

import click

from nexus_broker import __version__


@click.group()
@click.version_option(__version__)
def main() -> None:
    """Nexus Broker: inline MCP security broker."""


@main.command()
@click.option("--upstream", default="http://127.0.0.1:8100/mcp", show_default=True, envvar="SENTINEL_UPSTREAM_URL")
@click.option("--host", default="127.0.0.1", show_default=True, envvar="SENTINEL_BROKER_HOST")
@click.option("--port", default=8200, show_default=True, envvar="SENTINEL_BROKER_PORT")
@click.option(
    "--approver-url", default="http://127.0.0.1:8102/approve", show_default=True, envvar="SENTINEL_APPROVER_URL"
)
@click.option("--audit-log", default="audit/audit.jsonl", show_default=True, envvar="NEXUS_AUDIT_LOG")
@click.option(
    "--policy", "policy_file", default=None, envvar="NEXUS_POLICY_FILE", help="Policy file (default: the packaged one)."
)
def serve(upstream: str, host: str, port: int, approver_url: str, audit_log: str, policy_file: str | None) -> None:
    """Run the broker. Reads SENTINEL_BROKER_TOKEN, SENTINEL_UPSTREAM_URL, SENTINEL_APPROVER_URL, SENTINEL_CATALOG_DIR."""
    import uvicorn

    from nexus_broker import dashboard, semantic
    from nexus_broker.audit.log import AuditLog
    from nexus_broker.compat import broker_token
    from nexus_broker.engine import Engine
    from nexus_broker.policy import POLICY_FILE, PolicyStore
    from nexus_broker.server import build_server, wire_app

    token = broker_token()
    store = PolicyStore(policy_file or POLICY_FILE)
    log = AuditLog(audit_log, token)
    model = semantic.from_env()
    engine = Engine(store, log, model)
    server = build_server(upstream, token, engine, approver_url or None)
    click.echo(f"nexus broker {__version__}  http://{host}:{port}/mcp -> {upstream}")
    click.echo(f"policy {store.current().version}  audit {log.path}  signing key {log.kid}")
    click.echo(f"local model: {model.mode if model else 'off'}")
    click.echo(f"SOC dashboard http://{host}:{port}/soc (loopback only unless NEXUS_DASH_TOKEN is set)")
    app = server.streamable_http_app(host=host)
    app.router.routes[0:0] = dashboard.routes(log.path)  # read-only /soc pages next to /mcp (DESIGN 8.1)
    wire_app(app, server, engine)  # GET /healthz, and the audit thread and approver client close with the app
    try:
        asyncio.run(uvicorn.Server(uvicorn.Config(app, host=host, port=port, log_level="warning")).serve())
    finally:
        log.close()


@main.command()
def demo() -> None:
    """Start the tool server and broker, run Bronze and the audit test, then stop them."""
    from nexus_broker.demo import run_demo

    sys.exit(run_demo())


@main.command("dashboard")
@click.argument("log", type=click.Path(exists=True, path_type=Path))
@click.option("--out", type=click.Path(path_type=Path), default=Path("soc.html"), show_default=True)
def dashboard_cmd(log: Path, out: Path) -> None:
    """Write a static SOC dashboard snapshot of an audit log (the live one is at /soc on the broker)."""
    from nexus_broker import dashboard

    summary = dashboard.summarize(dashboard.tail_records(log))
    out.write_text(dashboard.render_page(summary), encoding="utf-8")
    click.echo(f"{summary['calls']} calls summarised -> {out}")


@main.group()
def audit() -> None:
    """Verify, export or view an audit log."""


@audit.command("verify")
@click.argument("log", type=click.Path(path_type=Path))
@click.option("--strict", is_flag=True, help="Require the head file and the expected key.")
@click.option(
    "--expect-key",
    default=None,
    help="Expected signing key: key id (16 hex) or public key (64 hex). Strict mode and --witness.",
)
@click.option(
    "--witness",
    "witness",
    default=None,
    help="File (or - for stdin) holding the broker's stdout. NEXUS_WITNESS lines are checked against the log.",
)
def audit_verify(log: Path, strict: bool, expect_key: str | None, witness: str | None) -> None:
    """Exit 0 if the log is intact, 1 if tampered, 2 if unreadable."""
    from nexus_broker.audit.chain import key_id
    from nexus_broker.audit.verify import VerifyResult, verify_log, verify_witness
    from nexus_broker.redact import safe_terminal

    kid = expect_key
    if expect_key and len(expect_key.strip()) == 64:  # strict mode compares key ids; a public key maps to its id
        try:
            kid = key_id(expect_key.strip())
        except ValueError:
            kid = expect_key
    result = verify_log(log, strict=strict, expect_key=kid)
    if witness is not None and result.ok:
        try:
            if witness == "-":
                result = verify_witness(result, log, sys.stdin, expect_key)
            else:
                with Path(witness).open(encoding="utf-8", errors="replace") as f:
                    result = verify_witness(result, log, f, expect_key)
        except OSError as e:
            result = VerifyResult(2, f"cannot read witness file: {e}")
    for warning in result.warnings:
        click.echo(safe_terminal(f"warning: {warning}"), err=True)
    prefix = "AUDIT OK" if result.ok else "AUDIT FAIL"
    click.echo(safe_terminal(f"{prefix}: {result.message} ({result.records} records, key {result.kid or 'n/a'})"))
    sys.exit(result.code)


@audit.command("export")
@click.argument("log", type=click.Path(exists=True, path_type=Path))
@click.option("--out", type=click.Path(path_type=Path), default=None, help="Output file (default: stdout).")
@click.option(
    "--format", "fmt", type=click.Choice(["ecs", "ocsf"]), default="ecs", show_default=True, help="Event schema."
)
def audit_export(log: Path, out: Path | None, fmt: str) -> None:
    """Write ECS or OCSF NDJSON for a SIEM (streamed, one record at a time)."""
    from nexus_broker.audit.export import export_ndjson

    try:
        if out is None:
            export_ndjson(log, sys.stdout, fmt)
        else:
            with out.open("w", encoding="utf-8", newline="\n") as f:
                click.echo(f"{export_ndjson(log, f, fmt)} events written to {out}")
    except ValueError as e:  # a log with a torn or edited line: say so instead of a traceback
        click.echo(f"cannot export {log}: {e}", err=True)
        sys.exit(2)


@audit.command("view")
@click.argument("log", type=click.Path(exists=True, path_type=Path))
@click.option("--run", default=None)
@click.option("--decision", type=click.Choice(["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]), default=None)
@click.option("--agent", default=None)
@click.option("--explain", type=int, default=None, help="Show the full explanation of this seq.")
def audit_view(log: Path, run: str | None, decision: str | None, agent: str | None, explain: int | None) -> None:
    """Print the log as a table."""
    from nexus_broker.audit.export import iter_records, render_explain, render_table, view_rows

    try:
        if explain is not None:
            match = next((r for r in iter_records(log) if r.get("seq") == explain), None)
            if match is None:
                click.echo(f"no record with seq {explain}", err=True)
                sys.exit(1)
            click.echo(render_explain(match))
            return
        click.echo(render_table(view_rows(iter_records(log), run, decision, agent)))
    except ValueError as e:
        click.echo(f"cannot read {log}: {e}", err=True)
        sys.exit(2)


@audit.command("ask")
@click.argument("log", type=click.Path(exists=True, path_type=Path))
@click.argument("question", nargs=-1, required=True)
@click.option("--json", "as_json", is_flag=True, help="Print the structured answer as JSON.")
def audit_ask(log: Path, question: tuple[str, ...], as_json: bool) -> None:
    """Ask a plain-English question about the log (no model: slots and intents, with the plan and scope shown)."""
    import json

    from nexus_broker import assistant, redact

    result = assistant.ask(log, " ".join(question))
    if as_json:
        click.echo(json.dumps(result, indent=2))  # ensure_ascii escapes control and bidi characters
        return
    clean = getattr(redact, "safe_terminal", assistant.safe_text)
    out = [result["answer"], "", result["line"]] + [f"warning: {w}" for w in result["warnings"]]
    if result["status"] != "ok":
        out += ["Try:"] + [f"  nexus_broker audit ask {log} '{x}'" for x in result["examples"][:5]]
    click.echo(clean("\n".join(out)))


@main.group()
def policy() -> None:
    """Policy tools."""


@policy.command("check")
@click.argument("file", type=click.Path(exists=True, path_type=Path), required=False)
def policy_check(file: Path | None) -> None:
    """Validate a policy file offline."""
    from nexus_broker.policy import POLICY_FILE, PolicyError, load_snapshot

    target = file or Path(os.environ.get("NEXUS_POLICY_FILE") or POLICY_FILE)
    try:
        snap = load_snapshot(target)
    except (PolicyError, OSError, ValueError) as e:
        click.echo(f"POLICY FAIL: {e}")
        sys.exit(1)
    click.echo(f"POLICY OK: version {snap.version}, {len(snap.agents)} agents")


from nexus_broker.adapt import register

register(main)
