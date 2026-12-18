# Day-1 runbook: change policy while the broker runs

Everything below edits one file, the **overlay** (`$NEXUS_POLICY_OVERLAY`, default `overlay.yaml` next to
`policy.yaml`; `/policy/overlay.yaml` in the container). The baked `policy.yaml` and the read-only `/catalog` are never
touched. The broker re-reads the overlay on the next call (about 20 ms to pick up), keeps the last good policy if a file
is bad, and audits every reload.

`nexus_broker` below is `python -m nexus_broker` (or `uv run --no-sync python -m nexus_broker`). Use `--file PATH` or
`NEXUS_POLICY_OVERLAY` to point at another overlay and `--policy PATH` or `NEXUS_POLICY_FILE` at another policy.

## The stopwatch workflow

1. **Dry run (5 s).** Same command plus `--dry-run`. Read the diff. The last line must be `POLICY OK (version ...)`.
   `POLICY FAIL: <reason>` means nothing was written and the reason says what to fix. A dry run never touches disk.
2. **Apply (under 1 s).** Same command without `--dry-run`. It validates the merged candidate in memory, saves the old
   overlay as `overlay.yaml.prev`, then swaps the new file in atomically (temp file in the same folder, fsync, rename).
3. **Verify.** Make the call that should now behave differently. Then check one of:
   - the audit log (`nexus_broker audit view <log>`, or `/soc`): a `_broker.config_reload` record, plus a
     `_broker.catalogue_downgrade` record if sensitivity dropped. The reload is written on the next call, even if that
     call is refused;
   - `GET /healthz`, if your build exposes it: `policy_version` / snapshot version changed;
   - `nexus_broker adapt list`: shows what is in force.
4. **Roll back (1 s) if anything looks wrong.** `nexus_broker adapt rollback`. Running it twice redoes the edit.

Other commands: `nexus_broker adapt check` (validate policy + overlay as the broker would load them),
`nexus_broker adapt remove <rule_id | class:<resource> | agent:<name>>`.

## Copy-paste templates (all with --dry-run; delete the flag to apply)

### 1. A new agent shows up
```
nexus_broker adapt onboard legal --owns legal --tools read_document,search_documents --dry-run
nexus_broker adapt onboard legal --owns legal --tools read_document --ceiling-owned Confidential --dry-run
nexus_broker adapt onboard legal --clone-from support --tools read_document --dry-run
```
Starts supervised: reads up to Internal outside its own domain, Confidential inside it, no other tools. Hard rules
still apply. The agent also needs an identity (token) in the catalogue's `agents.yaml`; the command warns if it has none.

### 2. "Only team X may see this document or resource"
```
nexus_broker adapt restrict-resource doc.DOC-120 --allow-agents hr --dry-run
nexus_broker adapt restrict-resource "doc.*" --allow-agents hr,finance --id admin.docs-limited --dry-run
nexus_broker adapt restrict-resource doc.DOC-120 --allow-agents hr --mode shadow --dry-run     # observe first
```
Writes a BLOCK rule on the resource for every agent except the ones named. Undo: `adapt remove <rule id>`.

### 3. Grant or revoke a tool
```
nexus_broker adapt grant finance web_fetch --dry-run
nexus_broker adapt grant finance web_fetch --tier core --dry-run
nexus_broker adapt revoke hr send_email --dry-run
```

### 4. A numeric approval threshold
```
nexus_broker adapt threshold create_payment --arg amount --above 5000 --effect STEP_UP --dry-run
nexus_broker adapt threshold create_payment --arg amount --above 20000 --effect BLOCK --id admin.payment-cap --dry-run
nexus_broker adapt threshold create_payment --arg amount --at-least 5000 --effect STEP_UP --mode shadow --dry-run
```
The same `--id` (default `admin.threshold-<tool>-<arg>`) updates the rule in place instead of adding a second one.

### 5. Reclassify a resource (the catalogue stays read-only)
```
nexus_broker adapt reclassify doc.DOC-900 Restricted --dry-run
nexus_broker adapt reclassify doc.DOC-210 Public --dry-run
```
Applies to the next read, and to values already read in a run: a value read at Restricted stays Restricted for the rest
of that run even if the resource is lowered later. Lowering sensitivity prints a warning and writes a
`_broker.catalogue_downgrade` audit record (never blocking) listing `{resource, old_class, new_class, source}`.

### 6. "Try this rule first" (shadow)
```
nexus_broker adapt threshold create_payment --arg amount --above 5000 --effect STEP_UP --mode shadow --dry-run
nexus_broker adapt restrict-resource doc.DOC-120 --allow-agents hr --mode shadow --dry-run
```
A shadow rule never changes a decision, the risk or trust scores, or `policy_ids`. It only adds
`shadow_matches: [{id, would_effect, reason}]` to the audit record (see `audit view --explain <seq>`). To switch it on,
repeat the command with the same `--id` and without `--mode shadow`.

## Rehearsal: the six drills

```
uv run --no-sync python scripts/drill.py
```

Runs in one process on a temporary copy of policy, catalogue and overlay (no broker, no ports), prints how long each
edit took (`adapt ms`) and how long from the end of the swap until the engine behaved differently (`reflected ms`,
limit 150), and exits 1 if any step is slow or wrong:

| # | Scenario | Command used | Must show |
| - | -------- | ------------ | --------- |
| 1 | Onboard an agent | `adapt onboard legal --owns legal --tools read_document,search_documents` | refused before, allowed after |
| 2 | Restrict a document | `adapt restrict-resource doc.DOC-120 --allow-agents hr` | finance blocked after |
| 3 | Payment threshold | `adapt threshold create_payment --arg amount --above 1000 --effect STEP_UP` | payment goes to approval |
| 4 | Reclassify a resource | `adapt reclassify doc.DOC-210 Restricted` | finance blocked after |
| 5 | Shadow rule (dry run first) | `adapt restrict-resource doc.DOC-210 --allow-agents hr --mode shadow` | decision unchanged, `shadow_matches` in audit |
| 6 | Rollback | `adapt rollback` | the previous behaviour is back |

## If something goes wrong

- `POLICY FAIL` on a dry run: nothing changed; read the reason (unknown tool, unknown agent, bad class, bad rule).
- The broker keeps the last good policy when it finds a bad file and audits `policy reload rejected`. Fix the file or
  run `nexus_broker adapt rollback`.
- A hand-edited overlay is fine (it is plain YAML), but `adapt` rewrites it without comments.
- Overlay keys: `version`, `policy_version`, `rules`, `agents`, `resource_classifications`, `settings`. Anything else
  is rejected.

## More requirement shapes

| Requirement as spoken | Command |
|:--|:--|
| "Stop the finance agent now" | `nexus_broker adapt freeze finance --dry-run` |
| "HR writes need a human" | `nexus_broker adapt require-approval --agents hr --actions write --dry-run` |
| "Mail to outside recipients needs a human" | `nexus_broker adapt require-approval --tools send_email --external --dry-run` |
| "Mail may only go to partner.example" | `nexus_broker adapt allow-recipients --domains partner.example --dry-run` |
| "No run may send more than 3 emails" | `nexus_broker adapt limit send_email --max 3 --dry-run` |
| Undo any of them | `nexus_broker adapt remove <rule id>` (for a limit: `remove budget:send_email`) or `adapt rollback` |

A limit counts uses inside one run and is off unless an operator sets it. A sub-domain is not the listed domain.
