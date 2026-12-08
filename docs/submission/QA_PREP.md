# Judge Q&A preparation

The rules say every member must be able to explain the code. Each person: read this, run the playground, and open
the files named.

## One-minute explanation

Nexus is an MCP proxy between the agents and the tools. For each call it checks the token, the grant and the read
ceiling; reads the facts it needs itself (invoice, vendor account, ticket owner); applies hard rules and data-flow
rules; looks at where each argument came from; and answers Allow, Monitor, Step-up or Block. Permission comes only
from facts. Text, scores, trust and the model can only make it more careful.

## Where things are

| Topic | File | Function |
|---|---|---|
| Call order, deadline, approval, dispatch | `nexus_broker/server.py` | `_Run._evaluate_and_dispatch`, `_approval`, `_dispatch` |
| Mandatory gate | `nexus_broker/engine.py` | `Engine.preflight` |
| Decision order | `engine.py` | `_decide` |
| Finance | `engine.py`, `finance.py` | `_finance`, `amount`, `InvoiceCoordinator` |
| Leak detection | `dlp.py`, `engine.py` | `occurrences`, `find`, `_release`, `_email_release` |
| Provenance, C1-C5 | `provenance.py`, `engine.py` | `Store.lookup`, `_combinations` |
| Policy and reload | `policy.py`, `policy/policy.yaml` | `load_snapshot`, `PolicyStore.current` |
| Audit | `audit/log.py`, `audit/verify.py` | `AuditLog.append`, `verify_log` |

## Likely questions

**Why not let a model decide?** A model can be talked into things; so can the agent it protects. Rules and verified
facts cannot. We integrated a small classifier; it ships off because it has not passed our promotion test.

**What happens with an attack in a language your detector does not know?** The detector is only one signal. Provenance
and data rules never read wording: a recipient seen only in free text, or confidential data leaving, is caught anyway.

**How would you bypass your own broker?** Paraphrase a secret into a message to a colleague. Ask for a harmful change
whose arguments look exactly like something a user would want. Both are stated in the report.

**Why Step-up and not Block for C5?** Attack templates often quote the user's own task, so blocking broke real work in
our measurements. A human can resolve it; the data cannot.

**What if the broker crashes?** Writes, egress and sensitive reads fail closed. A write whose reply was lost is logged
as unknown, never as prevented, and is not retried.

**Can you guarantee exactly-once payment?** No. Without an idempotency key upstream nobody can across a restart. We
guarantee one dispatch per coordinated in-flight invoice and an honest record.

**Can the audit log be forged?** Not without the broker token, from which the signing key is derived. With it, yes.
Next step: anchor the head outside the host.

**How do you scale to thousands of calls a second?** The decision is CPU-light (p50 under 15 ms here). State is per run,
so route by run id to many broker replicas; move run state and invoice locks to Redis; write audit records to an
append-only stream and sign in batches. Policy snapshots are already immutable and versioned.

**What is the trust score?** Starts at 100 in each run. Minus 20 per refused attempt and 10 per risky step-up, each
capped at 3. It can raise Allow to Monitor or Monitor to Step-up on a risky call. Nothing else.

**How do you add a new agent live?** A token in `agents.yaml` and a grant in `overlay.yaml`. No restart.

**Did you hard-code the sandbox?** No. A test fails the build if a sandbox id, account or address appears in the
broker's code or policy.

**Did you use AI to build it?** Yes, as the rules allow, and we say so in the proposal. Each of us can explain the code.
