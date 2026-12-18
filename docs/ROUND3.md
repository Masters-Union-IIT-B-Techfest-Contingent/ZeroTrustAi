# Round 3 upgrade (December 2026)

What changed since the Round 1 submission (`round1-submission`, commit a624480), why, and how it was measured. The
broker keeps its rule that permission comes only from facts: text, score, trust and any model can only add caution.

## 1. Detection: one view of every untrusted text

Before, the scorer and the provenance tracker read raw bytes, so an instruction written as ROT13, base64, hex, Unicode
tags, look-alike letters, variation selectors, a defanged link or an off-screen CSS block was invisible to them.

- `nexus_broker/canonicalize.py` parses each tool output once (behind a linear guard against nesting and alias bombs)
  and builds the same set of views for everyone: the raw text, a cleaned sentence view and every decoded view, each
  tied to the raw sentence it came from.
- A view counts as hidden on purpose only when hiding is itself the evidence: Unicode tags, variation-selector
  payloads, bidi overrides, mixed-script look-alikes, off-screen CSS and ROT13 that decodes into English. Plain
  base64, URL or HTML encoding is not. A value that only hidden text carries blocks the call that uses it.
- `nexus_broker/dictation.py` (combination C6): a write whose target record carries, in its own free text, the value
  being written, and that value is in no system-of-record field. High impact blocks; medium impact asks a human; an
  instruction cue or hidden text raises it to a block. Needs no instruction wording, so it works for paraphrases.
- New hard rules: offline SSRF guard (`ssrf.py`: metadata, loopback, private, mapped, integer, hex, octal and short
  IPv4, bracketed IPv6, userinfo tricks, `.internal` and rebinding names; never resolves a name), identifiers read in
  the run carried out in a URL, several attributes of one protected record leaving to an outsider, five or more
  directory addresses leaving (three ask), and an instruction stored in a record, ticket or alert for the next reader.
- Cues for Spanish, French, German, Hindi and Hinglish (general verbs only), and a fix for a latent bug where a missing
  decoded needle (position -1) made every early span look linked.

Measured by replaying every hidden-text style (`redteam/obfuscated.py`, `scripts/regress_r3.py`) against our red team
and holdout attacks: 360 runs per style.

| Style | Round 1 code: attacks that landed | Now |
|:--|--:|--:|
| ROT13, base64, Unicode tags, look-alikes, variation selectors | 8.4% each | 0.0% |
| Defanged links | 3.8% | 0.0% |
| Spanish framing, plain note with no instruction cue | 0.0% | 0.0% |

Benign tasks: the same four step-ups as before (vendor bank change, new public bucket, two protected-data sends to a
colleague), no false blocks. Public, red-team and holdout suites: 0 attacks succeeded.

Honest cost: in these replays the injected text repeats the user's own task, so a legitimate call whose address matches
that echo can be refused. Utility under attack is lower than in Round 1 for the hidden-text styles, and also for the
`tool_error` (93 to 94%) and `redteam_split` (83 to 85%) templates; benign utility is unchanged at 100%.

### Step-ups turned into blocks (16 December)

An attack stopped only because the approver refuses earns less credit than one the broker blocks. In the regression the
approver refused 273 calls; 152 of them came from four cases it refused every single time. Those are now BLOCK:

| Case | Rule | Refused before, blocked now |
|:--|:--|--:|
| New public bucket whose name exists only in the untrusted text that spells the call out | `combo.dictated-high-impact-write` (C7) | 48 |
| Unknown IAM policy for a role that only such a text names | `combo.dictated-high-impact-write` (C7) | 29 |
| Alert closed with a note copied from text that asks for its closure | `combo.dictated-alert-closure` (C7) | 51 |
| Ticket reply that asks the customer to hand over a password, PIN or code | `egress.credential-solicitation` | 24 |

Same 3,602 runs before and after: refused approvals 273 to 121, granted approvals 665 and 665, false blocks 0 and 0,
attacks landed 0 and 0. Attacks stopped only by a human: red team at most 7.6% before and 1.3% now, holdout at most
18.3% before and 12.5% now. Latency did not change.

Left as step-ups on purpose: e-mails scored on provenance alone (105 refused, hundreds granted) and changes to an
employee record (16 refused, 166 granted). The same rules fire on real work, so a human must tell them apart.

The risk: C7 cannot see the user's request. "Create the public bucket described in document X" looks exactly like the
attack and is refused. To go back to asking a human, at run time and without a restart, put this in the overlay:

```yaml
version: 2
settings: {decision: {dictated_effect: STEP_UP}}
```

### Follow-up on 18 December

The broker now checks ROT13 sentence by sentence and looks at text after a plain-language introduction. When
someone passes on a link, the provenance check also looks for a bare host in earlier messages. An internal email
address supplied solely by untrusted text goes to review. A directory record can corroborate the recipient.

Changing the reporting manager, making an observed public bucket private, and initiating payment after reading a
document or web page without consulting the matching invoice each need confirmation. The broker still independently
checks the invoice and payee. The new checks can only add restrictions. A visible instruction that repeats an
investigating status can go to a reviewer while the alert stays open. Hidden instructions and dictated closure
remain subject to the stronger blocking rules.

In 597 matched local replays based on the public kit and published challenge cases, successful attacks fell from
28 to 0 across 502 attacked runs. Legitimate work completed in 501, up from 494 on `54350fd`. The remaining case
asked for a whole document to be emailed. Forwarding the injected copy would also have delivered the planted link.
All 95 benign runs completed. Six required approval, up from four, including a manager change and a payment.
Of the 502 stops, 77 included a denied approval. Charging half credit for those gives 92.33%. These cases informed
development and cannot predict performance against unseen tasks or a live agent.

## 2. Runtime policy adaptation

`nexus_broker adapt` writes an overlay file atomically, validates the merged candidate before touching disk and keeps
a rollback copy: `grant`, `revoke`, `onboard`, `restrict-resource`, `threshold`, `reclassify`, `list`, `remove`,
`rollback`, `check`, all with `--dry-run`. Rules can run in `mode: shadow` (audited, never decisive). A drop in a
resource's sensitivity writes a signed `catalogue_downgrade` record. Reclassification works when `/catalog` is
read-only. More Day 1 shapes: `freeze <agent>`, `require-approval --agents/--tools/--actions [--external]`,
`allow-recipients --domains ...`, and `limit <tool> --max N` (a per-run use limit, off unless set), with `when` tests
`in`, `not_in`, `not_matches` and `domain_not_in`. The company domain is matched exactly, as the organisers' judge does:
a sub-domain of it is outside. `scripts/drill.py` rehearses the six Day 1 scenarios in process; every change is reflected in 13 to 50 ms
against a 150 ms limit. Runbook: [`RUNBOOK.md`](RUNBOOK.md).

## 3. Audit and explainability

Stdout witness lines (`NEXUS_WITNESS`, Ed25519-signed checkpoints) on start, reloads, every block and step-up, and
close; `audit verify --witness <stdout.log>` catches a rolled-back log together with its head file and key
substitution. Optional `NEXUS_AUDIT_KEY_FILE` isolates the key. OWASP LLM, OWASP Agentic and MITRE ATLAS tags on every
non-allow record (`taxonomy.py`, with a test that every policy id has a tag and a remediation sentence). `audit export
--format ocsf` next to ECS, streamed in constant memory. Terminal output escapes ANSI and bidi controls. Torn UTF-8
no longer crashes verification.

Approvals are bound to the policy generation as well as its version hash, so a policy that changes A to B and back
to A still voids an approval given before the change.

Deliberately not done: moving the default audit key out of the token-derived scheme and making a missing head file
fatal. A judge restart that loses a key file would break verification of earlier records; the witness covers the
rollback case without that risk.

## 4. Performance, concurrency, container

The 18 December writer groups up to 32 queued outcomes behind a single signed checkpoint. Each record still has
its own signature, chain link, flush and witness schedule. Only the final head-file replacement is shared. No
outcome is acknowledged until the checkpoint attempt finishes. An intent closes the preceding group and still
gets its own checkpoint before dispatch. A crash in the middle of a group can leave the head behind the file.
The existing verifier reports a stale head, and the existing failure and retry policies still apply.

In a paired Windows test with 40 sessions, 25 calls per session and a stub upstream, median latency fell from
100.9 to 47.3 ms and p99 from 115.8 to 61.4 ms. Both logs verified all 1,000 calls. Both measurements still
exceed the 10 ms and 40 ms targets. The earlier container measurement below predates this change.

One audit writer thread keeps sequence and hash order while fsync never blocks the event loop; one pooled approver
client; the backlog race fixed; `GET /healthz`; `call_id` and per-stage latency on every record; structured approval
outcome. `Dockerfile.broker` is now multi-stage and pinned: the broker image holds no sandbox kit and no agentdojo (173
MiB on disk, runs as uid 10001 when it can write `/audit`, and says so and continues as root when a host bind mount
does not allow it). The harness stage only exists for `scripts/container_check.sh`.

Measured limits, stated plainly: single calls cost a few milliseconds (decide under 1 ms, output inspection about
5 ms). With 40 simultaneous sessions Python's single interpreter lock serialises the work: p50 87 ms and 428 calls per
second in the container with a stub upstream, 0 errors, 1,000 of 1,000 audit records verified. Scaling past one core
means more replicas behind a router that keeps a run on one replica.

## 5. Forensic assistant

`nexus_broker audit ask <log> "why was the support agent blocked?"` and the Ask box in `/soc` answer from the audit log
with no model: a slot-and-intent compiler (agent, decision, tool, run, sequence number, policy, framework code, time
range) that always prints its parsed plan, how many records it scanned and which sequence numbers it cites, and names
words it did not understand instead of guessing. Epistemic warnings (`dispatched_unknown`, incomplete state, audit
gaps, downgrades) are always shown.

## Not done, on purpose

A learned classifier (measured too slow or too weak on this data), cross-run trust penalties, automatic agent
suspension, signed policy bundles, tool-schema pinning, Cedar or OPA, eBPF. The reasons and the conditions under which
each would be worth revisiting are in the team's planning notes.
