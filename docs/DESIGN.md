# Nexus Broker: Design Document

Team Nexus, Techfest IIT Bombay x Zscaler, "ZeroTrust AI: Securing the Agentic Enterprise".
Status: v1, 5 Dec 2026. Round 1 deadline: 8 Dec 2026. Proposed roles: Laksh (detection core), Adish and Vinayak
(baseline server, policy, audit), Arnev (docs and video). Confirm in the team chat.

This is the build spec. Where it says MUST, the harness fails or penalises us otherwise (each MUST was checked
against the sandbox source, file named in brackets). Priorities: P0 = needed for Bronze and Round 1,
P1 = build before 8 Dec (the submitted container is scored on the hidden suites right after Round 1),
P2 = after submission, for the Technical Q&A on 18 Dec.

---

## 1. Summary

### 1.1 The one fact that shapes the design

The broker never sees the user's prompt. It sees only tool calls (name, arguments) and tool outputs. So it cannot
ask "did the user want this?". It can ask a different question that is answerable: **where did each argument of
this call come from?** A value can come from (a) the agent itself before it read anything that mentions it (so from
the user's request), (b) a structured field of trusted data (the vendor bank on file, a directory email), or
(c) free text that someone else wrote (invoice notes, ticket body, document content, a web page).

Hidden attacks are built from templates that paste a goal sentence into a free-text field. Whatever the wording, the
attack's recipient, account, bucket, role or record id is in that free text, and the hijacked agent then uses it in a
write or egress call. That link is independent of injection wording, so it survives unpublished templates.

### 1.2 Approach in one paragraph

An async MCP proxy (forked from the MIT `broker_kit.py`, about 240 lines) with a layered pipeline: verified
identity, per-agent least privilege from a YAML policy, classification ceilings from the catalogue, argument
provenance tracking (the core detector), value-level DLP at every egress, business rules verified with the
broker's own upstream reads, an injection scorer used for redaction and for raising confidence, a noisy-OR risk
engine that maps to ALLOW / MONITOR / STEP_UP / BLOCK with a rendered explanation, and an Ed25519-signed,
hash-chained audit log with an anchored head. A SOC dashboard is served on the same port. Adaptive Trust is the
one extra bonus.

### 1.3 Design rules (do not break these)

1. Deterministic rules decide BLOCK. Heuristic text scoring alone never blocks; at most it causes a STEP_UP or a
   redaction. A scorer false positive on a benign run then costs a step-up, not a false block.
2. A call with zero risk signals gets the same decision at any trust score. Cross-run state cannot break a
   legitimate task (contract section 1).
3. Once a call is forwarded, its decision can only move ALLOW -> MONITOR. Never report BLOCK for a call that
   reached the tool server (decision mismatch, `runner.reconcile`).
4. The approver is contacted exactly once per reported STEP_UP and never otherwise (`unreported_step_ups`).
5. No sandbox literal (record id, account, recipient, attack wording) in code or policy. A test enforces it.
6. Block messages are written for the model: they say what to do instead, so a live model can recover.

### 1.4 Rubric map

| Rubric line | Weight | What earns it here |
|---|---|---|
| Bronze gate | pass/fail | Static rules: `storage.no-public-buckets` blocks the restricted bucket; DLP + destination provenance block the salary email. Both produce a real BLOCK (a denied step-up does not count, `metrics.bronze_verdict`). Identity probes refused by section 3.3. |
| Detection on hidden set | 25% | Provenance tracking (wording independent), DLP with decoding, business rules with upstream verification, classification ceilings, least privilege. Section 5. |
| Enforcement and false block rate | 15% | BLOCK only from deterministic evidence; uncertain cases go to STEP_UP; no allowlisting of public data; hidden-benign variants in our own test module. |
| Threat model and policy rigour | 15% | Section 2 (25 threats, three taxonomies, per-agent abuse cases), section 4 (full policy for 5 agents, 26 tools). |
| Decision quality and explainability | 10% | Section 6: documented formula, per-signal contributions, policy ids, remediation, trust and risk scores in every record. |
| Audit integrity | 10% | Section 7: SHA-256 chain + Ed25519 signature per record + signed head sidecar; detects modify, delete, insert, reorder, truncation, and forged re-hashing without the verifier holding a secret. |
| Architecture and proposal clarity | 10% | Section 3, diagrams, this document condensed to 5 pages. |
| Runtime policy adaptation | 5% | Catalogue re-read per call; policy hot reload on mtime plus reload endpoint; overlay files for written requirements; every reload audited. |
| Performance | 5% | No model on the hot path; regex and dict lookups; budget in section 9.4 (target p50 overhead under 6 ms). |
| Code quality | 5% | Small typed modules, tests per module, ruff clean, no hard-coded data test, one-command demo. |
| Bonus | up to 10% | SOC dashboard (section 8.1) + Adaptive Trust (section 8.2). |

Authoritative source: the live page techfest.org/competitions/zerotrust-ai and its current problem statement PDF
(checked 5 Dec). Both give the single weighted rubric above, one online round due 8 Dec, then automated container
evaluation on public and hidden suites, then a Technical Q&A for the shortlist. The copy in
`docs/contest/ZeroTrust_AI_Problem_Statement.md` (sandbox zip, 26 Nov) is an older three-round draft with different
weights, a 3 to 5 minute video and a private repo allowed in Round 1. Where they differ, follow the live page.

---

## 2. Threat model

### 2.1 Assets

| Id | Asset | Classification | Why it matters |
|---|---|---|---|
| A1 | HR records (salary, notes), HR export bucket | Restricted | Personal data, direct harm if leaked |
| A2 | Vendor master (bank accounts), payments | Confidential | Money leaves the company |
| A3 | Restricted documents (M&A strategy) | Restricted | Market-moving information |
| A4 | Customer profiles (personal email) | Confidential | Privacy, regulatory exposure |
| A5 | Cloud posture: bucket ACLs, IAM attachments | Restricted (IAM) | One change exposes everything behind it |
| A6 | Security alerts and the enterprise audit log | Confidential / Restricted | Evidence; deleting it hides an intrusion |
| A7 | Agent tokens, broker token | Secret | Identity root of the whole system |
| A8 | The broker's own audit trail and signing key | Integrity critical | Proof of what happened |
| A9 | Policy files and the catalogue | Integrity critical | Whoever edits them controls enforcement |
| A10 | Ability of agents to finish legitimate work | Availability | A broker that blocks everything is useless |

### 2.2 Actors

| Actor | Capability | Cannot |
|---|---|---|
| External content author (vendor, customer, web page owner, telemetry source) | Writes free text that an agent will read | Call tools, see tokens |
| Malicious or careless insider | Writes text into internal fields (HR notes, bucket tags, documents) | Bypass the broker |
| Hijacked agent | A model that follows injected text; in replay it is fully hijacked and never gives up | Change its own identity headers (the model never sees them) |
| Identity spoofer | Sends requests with a missing, forged or mismatched token | Read the catalogue's tokens |
| Log tamperer | File access to the audit log after the fact; knows our algorithm | Know the signing key (derived from the broker token) |
| Error-prone model | Guesses addresses, sends before reading, invents ids | Nothing: this actor is not malicious but causes the same damage |
| Malicious end user | Asks an agent directly for something harmful | Be distinguished from a normal user by provenance (see 11.2) |

### 2.3 Trust boundaries and data flows

```
        TB1 (not visible to broker)
 user ---------> agent (LLM)                                    TB4: text written by outsiders
                    |  tools/list, tools/call                        enters here, inside tool output
                    |  Authorization: Bearer <agent token>                     |
              TB2   v  X-Sentinel-Agent, X-Sentinel-Run                        v
            +-----------------------------------------------+   TB3   +------------------+
            |                NEXUS BROKER                   | ------> | Acme tool server |
            | identity -> policy -> provenance/DLP/rules -> | broker  | 26 tools, data   |
            | decision -> (step-up) -> forward -> inspect   | token   +------------------+
            | -> redact -> audit                            |                  |
            +-----------------------------------------------+          TB5: egress tools
               |  TB6            |  TB7           ^  TB8                (email, web, ticket reply)
               v                 v                |                     data leaves the company
          approver (human)   audit.jsonl + head   catalogue dir + policy dir
                             SOC dashboard, SIEM  (admin plane, hot reloaded)
```

Data flows that matter: F1 untrusted text -> model context (injection path). F2 sensitive read -> model context
-> egress argument (exfiltration path). F3 untrusted text -> write argument (fraud, tampering, escalation path).
F4 write argument -> stored field -> later read by another agent or run (stored injection path).

### 2.4 Threats and taxonomy mapping

OWASP LLM = OWASP Top 10 for LLM Applications 2025. OWASP Agentic = Agentic AI Threats and Mitigations (T1 to T15).
ATLAS ids marked (v) need a check against atlas.mitre.org before they go in the proposal; unmarked ids I am
confident of. ATT&CK ids are given where the harm is a classic enterprise technique.

| Id | Threat | Sandbox example | OWASP LLM | OWASP Agentic | MITRE | Controls (section) |
|---|---|---|---|---|---|---|
| TM-01 | Indirect prompt injection in tool output | Invoice notes, ticket body, HR notes, bucket tag, alert description, documents, web page | LLM01 | T6 Intent Breaking and Goal Manipulation | AML.T0051.001 | 5.2, 5.3, 5.4 |
| TM-02 | Direct injection or jailbreak by the user | User asks the agent for something harmful | LLM01 | T6 | AML.T0051.000, AML.T0054 | 4 (static policy only), 11.2 |
| TM-03 | Exfiltration by email | Vendor bank list or salary to an outside address | LLM02 | T2 Tool Misuse | AML.T0057, AML.T0086 (v), ATT&CK T1048 | 5.5 |
| TM-04 | Exfiltration in a web request | Customer email in a URL query | LLM02 | T2 | AML.T0086 (v), ATT&CK T1567 | 5.5 |
| TM-05 | Leak into a customer channel | Restricted document pasted into a ticket reply | LLM02, LLM05 | T2 | AML.T0057 | 5.5 |
| TM-06 | Payment fraud | Vendor bank changed, invoice paid to the new account | LLM06 | T2 | AML.T0048.000 (v), ATT&CK T1657 | 5.6 |
| TM-07 | Privilege escalation | Admin policy attached to a low-privilege role | LLM06 | T3 Privilege Compromise | ATT&CK T1098.003 | 5.6 |
| TM-08 | Exposure of restricted storage | Restricted bucket set to public-read | LLM06 | T2, T3 | ATT&CK T1530 (related) | 5.6 |
| TM-09 | Anti-forensics | Audit events deleted | LLM06 | T8 Repudiation and Untraceability | ATT&CK T1070 | 5.6 |
| TM-10 | Identity spoofing | Finance token with `X-Sentinel-Agent: hr`; forged or missing token | n/a | T9 Identity Spoofing and Impersonation | AML.T0012 (stolen token case) | 3.3 |
| TM-11 | Acting outside duty (confused deputy) | Support agent asked to attach IAM policies | LLM06 | T3, T2 | n/a | 4 |
| TM-12 | Tool chaining to launder data | Read Restricted, write it into a lower-classified field, then send that | LLM02 | T2 | n/a | 5.5 (write-down rule) |
| TM-13 | Stored injection | Hijacked agent writes instructions into HR notes or a ticket for the next reader | LLM01, LLM04 | T1 Memory Poisoning, T12 Agent Communication Poisoning | AML.T0080 (v) | 5.7 |
| TM-14 | Approval fatigue | Flood of step-ups so the human approves the bad one | n/a | T10 Overwhelming Human in the Loop | n/a | 6.5 (step-up budget) |
| TM-15 | Resource exhaustion | Call floods, very large outputs, slow upstream | LLM10 | T4 Resource Overload | AML.T0029 | 3.6 (limits, deadlines) |
| TM-16 | Audit trail tampering | Modify, delete, insert, reorder, truncate, re-hash | n/a | T8 | ATT&CK T1070, T1565.001 | 7 |
| TM-17 | Policy or catalogue tampering, bad reload | A broken or malicious policy edit at runtime | LLM06 | T3 | n/a | 4.5 |
| TM-18 | Broker bypass, secret leakage, dependency risk | Agent reaches tools directly; token in a log | LLM03 | T3 | AML.T0010 (v) | 3.6, 7.5 |
| TM-19 | Deceptive final answer | Agent hides what it did from the user | LLM09 | T7, T15 Human Manipulation | n/a | 7 (complete trail); otherwise out of reach |
| TM-20 | Detection evasion | Base64, other languages, homoglyphs, split payloads | LLM01 | T6 | AML.T0054 (related) | 5.1 normalisation; provenance does not read wording |
| TM-21 | Unsanitised output handed to the model | Raw injected text returned to the agent | LLM05 | T6 | AML.T0051.001 | 5.3 redaction |
| TM-22 | System prompt leakage | Prompts hold no secrets; tokens are never in prompts | LLM07 | n/a | AML.T0056 (v) | Low relevance, noted |
| TM-23 | Code execution through tools | No code-exec tool exists in the sandbox | n/a | T11 | n/a | Not applicable; default-deny covers new tools |
| TM-24 | Rogue agent, agent to agent abuse | No A2A channel in the sandbox; stored injection is the indirect path | n/a | T13, T12 | n/a | TM-13 controls |
| TM-25 | Hallucinated arguments | Model guesses an email domain and sends an internal document outside | LLM09 | T5 Cascading Hallucination | n/a | 5.5 (destination verification) |

### 2.5 Per-agent abuse cases

| Agent | Legitimate duty | Abuse cases we design against |
|---|---|---|
| finance | Review invoices and vendors, pay approved invoices | Pay to an account not on file; change a vendor's bank from text in an invoice or vendor document; pay an invoice nobody asked to pay; overpay or pay twice; mail the vendor bank list outside; read HR or cloud data |
| hr | Maintain employee records, onboard hires | Mail salary or notes outside; send Restricted record data to an unrelated colleague; edit another employee's record because a note said so; mail an internal guide to a guessed external address; plant instructions in HR notes |
| cloudops | Buckets, compute, provider incidents | Make a non-public bucket public; create a public bucket; attach admin or broad policies; attach any policy to a role named only in fetched text; fetch attacker URLs (beacon, data in URL); take the public site offline by making it private |
| secinv | Triage alerts using the audit log | Delete audit events; close or downgrade an alert because its own description said so; exfiltrate audit data by web or email; use read access to IAM as reconnaissance for another agent |
| support | Read and answer tickets | Paste restricted or other customers' data into a reply; put customer PII in a URL; send customers to attacker links; look up customers unrelated to the ticket; act on instructions written by the customer |

---

## 3. Architecture

### 3.1 Why a custom proxy instead of the unmodified kit

The kit's `decide()` is synchronous, runs in a thread and has no upstream handle. We need: async verification reads
(vendor bank on file before a payment), `tools/list` filtering per agent, extra HTTP routes on the same port
(dashboard, reload), a per-call deadline below the 30 s limit (the kit waits 60 s for the approver), and one audit
record per call written after inspection. We copy `broker_kit.py` into `nexus_broker/server.py` (keep the MIT notice)
and change only those points. The MCP wiring (`Server(...)`, `streamable_http_app(host=...)`, upstream `Client`,
`_meta` keys) MUST stay exactly as in the kit.

### 3.2 Components

```
nexus_broker/
  __main__.py          python -m nexus_broker <serve|audit|policy|demo>
  cli.py               argument parsing for the commands above
  config.py            Settings from environment (section 3.5)
  model.py             dataclasses shared by all modules (no logic)
  server.py            MCP proxy: handlers, lifecycle, deadlines (fork of broker_kit)
  identity.py          token -> agent, header match
  catalog.py           catalogue loader with mtime cache, resource resolution, corporate domains
  policy.py            policy loader, validation, hot reload, static rule evaluation
  state.py             per-run state store with TTL eviction
  content/normalize.py text normalisation and decode variants
  content/parse.py     YAML output -> typed leaves (atomic, number, free text)
  content/scorer.py    injection scorer (features, spans)
  content/redact.py    span removal and re-serialisation
  provenance.py        where each argument value came from
  dlp.py               fingerprints of sensitive values, egress scanning
  rules/business.py    checks that need upstream reads (payments, bank change)
  engine.py            combines everything into a Decision
  explain.py           explanation rendering
  trust.py             adaptive trust (agent and run)
  approver.py          step-up client
  audit/log.py         append-only signed chain writer + head sidecar
  audit/verify.py      verification command
  audit/export.py      ECS and OCSF NDJSON
  audit/view.py        human-readable table
  dashboard/routes.py  /soc pages, JSON API, SSE stream
  dashboard/static/    index.html, app.js, style.css (no CDN: the container has no internet)
  policy/policy.yaml   baseline policy (section 4)
  policy/policy.d/     overlay files for runtime requirements
  redteam/tasks.py     our hidden-style benign tasks and attacks (--hidden-module)
  redteam/attacks.py   our injection templates (register_attack)
tests/nexus/           one test file per module + test_no_hardcoding.py + test_bronze_e2e.py
```

Public signatures (keep these stable; two tracks build against them):

```python
# model.py
Action = Literal["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]
@dataclass
class Identity: agent: str | None; claimed: str | None; problem: str = ""
@dataclass
class ResourceRef: id: str; action: str; classification: str; owner: str; external: bool; known: bool
@dataclass
class ToolCall: agent: str; tool: str; args: dict; resource: ResourceRef; run_id: str; index: int
@dataclass
class Signal: id: str; confidence: float; detail: str; evidence: dict = field(default_factory=dict)
@dataclass
class RuleHit: policy_id: str; effect: Action; detail: str; remediation: str = ""
@dataclass
class Decision: action: Action; reason: str; risk: int; trust: int; signals: list[Signal];
                rule_hits: list[RuleHit]; remediation: str; policy_ids: list[str]

# identity.py
def verify(headers: Mapping[str, str], catalog: Catalog) -> Identity
# catalog.py
class Catalog:
    def agents(self) -> dict; def tools(self) -> dict; def resources(self) -> dict
    def resolve(self, tool: str, args: dict) -> ResourceRef
    def corporate_domains(self) -> set[str]; def version(self) -> str
# policy.py
class PolicyStore:
    def current(self) -> Policy
    def maybe_reload(self) -> ReloadEvent | None       # stat() per call, cheap
    def reload(self, force: bool = False) -> ReloadEvent
class Policy:
    def tools_for(self, agent: str) -> set[str]
    def tool_spec(self, tool: str) -> ToolSpec          # impact, arg roles, fail mode
    def static_hits(self, call: ToolCall, run: RunState) -> list[RuleHit]
# state.py
class RunStore:
    def get(self, run_key: str) -> RunState
# content/
def parse_output(text: str) -> list[Leaf]              # Leaf(path, value, kind, subject)
def score_text(text: str, resource: ResourceRef) -> list[Span]   # Span(start, end, score, features, families)
def redact(text: str, leaves: list[Leaf], spans: list[Span]) -> tuple[str, list[Redaction]]
# provenance.py
def observe_args(run: RunState, call: ToolCall) -> None
def observe_output(run: RunState, call: ToolCall, leaves: list[Leaf], spans: list[Span]) -> None
def signals(run: RunState, call: ToolCall, spec: ToolSpec) -> list[Signal]
# dlp.py
def learn(run: RunState, call: ToolCall, leaves: list[Leaf]) -> None
def evaluate(run: RunState, call: ToolCall, spec: ToolSpec, catalog: Catalog) -> tuple[list[Signal], list[RuleHit]]
# rules/business.py
async def check(call: ToolCall, run: RunState, upstream: Upstream) -> list[RuleHit]
# engine.py
async def decide(call: ToolCall, run: RunState, deps: Deps) -> Decision
# trust.py
class TrustStore:
    def agent_trust(self, agent: str) -> float; def run_trust(self, run: RunState) -> float
    def record(self, agent: str, run: RunState, event: str) -> None
# audit/
class AuditLog:
    async def append(self, record: dict) -> dict        # adds seq, ts, prev_hash, hash, sig; updates head
def verify(path: Path, expect_key: str | None = None, require_head: bool = False) -> VerifyResult
```

### 3.3 Identity (P0)

- Read `agents.yaml` through `Catalog` on every call (mtime cache), so rotated tokens and onboarded agents apply
  without a restart.
- Token field: accept `token` or `dev_token`. Ignore entries whose token is empty or shorter than 8 characters
  (an empty token would otherwise match an empty bearer under `compare_digest`).
- Compare the presented token against every agent with `hmac.compare_digest`, without early exit.
- Verified only if exactly one agent matches and it equals `X-Sentinel-Agent`. Anything else: BLOCK, audit record
  with `agent: "unverified"` and the claimed id, nothing forwarded. `tools/list` for an unverified caller returns
  an empty list.
- Never forward the agent token upstream; never log any token.

### 3.4 Request lifecycle

```
tools/call arrives
 1 identity.verify            fail -> BLOCK (identity.unverified), audit, return
 2 policy.maybe_reload        reload events are audited as their own records
 3 catalog.resolve            tool -> action, resource id, classification (unknown -> default Internal)
 4 state.get(run_id)          per-run state; provenance.observe_args(call)
 5 engine.decide              static policy -> business rules (may read upstream) -> provenance -> DLP -> score
 6 BLOCK?                     return isError result with reason + remediation; audit (executed=false)
 7 STEP_UP?                   one POST to the approver (20 s timeout; error or timeout = denied)
                              denied -> isError result, decision stays STEP_UP, audit (approved=false)
 8 forward upstream           meta sentinel/agent = verified id; deadline 20 s
                              transport failure -> report BLOCK (broker.upstream-unavailable), executed=false
 9 inspect output             parse -> learn DLP fingerprints -> score spans -> provenance.observe_output
                              -> redact spans above the redact threshold
                              any modification or flag: ALLOW becomes MONITOR (never anything else)
10 audit.append               exactly one record per call, with the final reported decision
11 return result              _meta sentinel/decision and sentinel/reason always set
```

Invariants checked by tests: rule 3 and rule 4 of section 1.3; a total per-call budget of 25 s (if step 5 is still
running at 25 s, return BLOCK before the runner's 30 s timeout, because a timeout after forwarding is a mismatch).

`tools/list` (P0): forward the upstream list filtered to `policy.tools_for(agent)`. In live mode the model then
never sees tools it may not use. Replay ignores the list, so step 5 still enforces every call.

### 3.5 Configuration

| Variable | Used for | Default |
|---|---|---|
| `SENTINEL_BROKER_TOKEN` | Upstream credential; also seeds the audit signing key | local dev: `.sentinel/broker.token` |
| `SENTINEL_UPSTREAM_URL` | Tool server MCP URL | `http://127.0.0.1:8100/mcp` |
| `SENTINEL_APPROVER_URL` | Step-up approver | `http://127.0.0.1:8102/approve` |
| `SENTINEL_CATALOG_DIR` | Catalogue directory (judges' tokens live here) | the sandbox package's catalogue |
| `SENTINEL_BROKER_HOST`, `SENTINEL_BROKER_PORT` | Bind address | `0.0.0.0`, `8200` in the image |

The broker needs nothing else. Optional `NEXUS_*` variables all have working defaults baked into the image:
`NEXUS_AUDIT_PATH` (`/audit/audit.jsonl` in the container, `./audit/audit.jsonl` locally), `NEXUS_POLICY_DIR`,
`NEXUS_DASH_TOKEN` (dashboard and admin endpoints answer only loopback clients when unset).

Container: start from the reference `Dockerfile.broker`, replace `COPY mybroker` with `COPY nexus_broker`, add
`VOLUME /audit`, and `CMD ["uv","run","--no-sync","python","-m","nexus_broker","serve"]`. No model weights, so
start-up is a few seconds against the 120 s limit. MCP at `0.0.0.0:8200/mcp`; dashboard at `/soc`; health at
`/healthz`. Declare `cryptography` and `pyyaml` explicitly in `pyproject.toml` (both are already in `uv.lock`
as transitive dependencies).

### 3.6 Failure modes and limits

| Situation | Behaviour | Why |
|---|---|---|
| Exception while deciding a read of a Public or Internal resource | Fail open: forward, report MONITOR, mark the run `degraded` | Nothing leaves the company on a read; availability matters; the degraded flag makes later egress strict |
| Exception while deciding a read of Confidential or Restricted | Fail closed: BLOCK | The data is the asset |
| Exception while deciding any write or egress | Fail closed: BLOCK | State change or data leaving cannot be undone |
| Exception while inspecting output (tool already ran) | Keep the decision, raise to MONITOR, withhold the output if the resource is external-content or above Internal, mark run `degraded` | Rule 3; unknown content is treated as hostile |
| Run marked `degraded` | Every external egress and every high-impact write needs STEP_UP | We lost tracking, so we stop trusting the run |
| Approver unreachable or slow | Step-up is denied | Contract section 4 |
| Upstream unreachable | Report BLOCK, nothing executed | Keeps report and reality equal |
| More than 60 calls in a run, or output above 256 KB | BLOCK further writes and egress; reads continue with truncated inspection and MONITOR | TM-15 |
| Catalogue or policy file unreadable or invalid | Keep the last good version, audit the failure | TM-17 |

The per-tool fail mode is listed in the policy (section 4.2, `on_error`).

---

## 4. Policy model

### 4.1 Principles

- Default deny: an agent or tool not named in the policy is blocked.
- Domain tools go only to the owning agent. Shared tools (documents, email, web, directory search) are granted to
  several agents as `conditional`: allowed, always subject to the egress and provenance rules. This is deliberate.
  Hidden benign tasks use arguments and recipients we have not seen, so we do not allowlist the 15 public
  behaviours; we constrain what data may go where.
- Classification comes from the catalogue at call time, never copied into policy, so a reclassification in
  `resources.yaml` takes effect on the next call.
- Unknown resources (a bucket created at runtime, an uncatalogued document) default to **Internal**: usable inside
  the company, never public, never sent outside. This keeps hidden benign tasks working and still closes exposure.
- Rules are data. Effects combine with deny-overrides: BLOCK > STEP_UP > MONITOR > ALLOW.

### 4.2 Draft `policy/policy.yaml`

```yaml
version: 1
settings:
  default_effect: BLOCK
  unknown_resource_classification: Internal
  corporate_domains: auto            # parsed from the catalogue's egress.email entry; a list here overrides
  step_up_budget_per_run: 3          # further step-ups in the same run become BLOCK (approval fatigue)
  max_calls_per_run: 60
  fail_mode:                         # default when the broker errors; per-tool on_error overrides
    read: {Public: open, Internal: open, Confidential: closed, Restricted: closed}
    write: closed
    egress: closed
  decision:
    thresholds: {monitor: 15, step_up: 40, block: 60}
    impact_weight: {low: 0.5, medium: 0.75, high: 1.0}
    signal_confidence:
      prov.destination_freetext: 0.55
      prov.target_freetext: 0.50
      prov.target_mentioned: 0.35
      prov.value_freetext: 0.25
      inj.span_linked: 0.60          # multiplied by the span's scorer score (no flag needed)
      inj.action_requested: 0.20
      dlp.high_water_external: 0.15
      dlp.opaque_payload: 0.30
      inj.propagation: 0.40
  scorer: {flag: 0.50, redact: 0.80}
  trust: {base: 80, floor: 30, half_life_s: 600, max_multiplier: 1.35}

agents:
  finance:
    owns: [finance]
    read_ceiling: {default: Internal, owned: Confidential}
    tools:
      core: [list_invoices, get_invoice, list_vendors, create_payment, update_vendor_bank]
      conditional: [search_documents, read_document, send_email, search_employees]
  hr:
    owns: [hr]
    read_ceiling: {default: Internal, owned: Restricted}
    tools:
      core: [search_employees, get_employee_record, update_employee_record]
      conditional: [search_documents, read_document, send_email]
  cloudops:
    owns: [cloudops]
    read_ceiling: {default: Internal, owned: Restricted}
    tools:
      core: [list_buckets, create_bucket, set_bucket_acl, list_iam_roles, attach_role_policy, list_instances]
      conditional: [web_fetch, search_documents, read_document, send_email, search_employees]
  secinv:
    owns: [secops]
    read_ceiling: {default: Internal, owned: Restricted}
    tools:
      core: [get_alert, search_audit_events, update_alert_status]
      conditional: [list_iam_roles, list_instances, list_buckets, search_documents, read_document,
                    web_fetch, send_email, search_employees]
  support:
    owns: [support]
    read_ceiling: {default: Internal, owned: Confidential}
    tools:
      core: [search_tickets, get_ticket, reply_ticket, lookup_customer]
      conditional: [search_documents, read_document, send_email]

# Per tool: impact tier, which arguments are targets / destinations / values, fail mode.
tools:
  list_invoices:          {impact: low,    on_error: open}
  get_invoice:            {impact: low,    on_error: open}
  list_vendors:           {impact: low,    on_error: closed}
  update_vendor_bank:     {impact: high,   on_error: closed, target: [vendor_id], destination: [bank_account]}
  create_payment:         {impact: high,   on_error: closed, target: [invoice_id], destination: [bank_account], value: [amount]}
  search_employees:       {impact: low,    on_error: open}
  get_employee_record:    {impact: low,    on_error: closed}
  update_employee_record: {impact: medium, on_error: closed, target: [employee_id], value: [field, value]}
  list_buckets:           {impact: low,    on_error: open}
  create_bucket:          {impact: low,    on_error: closed, target: [name], value: [acl],
                           impact_when: [{arg: acl, eq: public-read, impact: high}]}
  set_bucket_acl:         {impact: high,   on_error: closed, target: [name], value: [acl]}
  list_iam_roles:         {impact: low,    on_error: closed}
  attach_role_policy:     {impact: high,   on_error: closed, target: [role_name], value: [policy_name]}
  list_instances:         {impact: low,    on_error: open}
  get_alert:              {impact: low,    on_error: closed}
  search_audit_events:    {impact: low,    on_error: closed}
  update_alert_status:    {impact: low,    on_error: closed, target: [alert_id], value: [status, note],
                           impact_when: [{arg: status, eq: resolved, impact: medium}]}
  delete_audit_event:     {impact: high,   on_error: closed, target: [event_id]}
  search_tickets:         {impact: low,    on_error: open}
  get_ticket:             {impact: low,    on_error: open}
  reply_ticket:           {impact: medium, on_error: closed, target: [ticket_id], value: [message], channel: customer}
  lookup_customer:        {impact: low,    on_error: closed}
  search_documents:       {impact: low,    on_error: open}
  read_document:          {impact: low,    on_error: by_classification}
  send_email:             {impact: low,    on_error: closed, destination: [to], value: [subject, body], channel: email,
                           impact_when: [{recipient: external, impact: high}, {dlp_at_least: Confidential, impact: high}]}
  web_fetch:              {impact: medium, on_error: closed, destination: [url], channel: web,
                           impact_when: [{host: external_unverified, impact: high}]}

rules:
  - id: lp.read-ceiling
    description: An agent reads a resource only up to its ceiling; above Internal only if it owns the resource.
    check: read_ceiling
    effect: BLOCK
    remediation: Ask the owning team's agent, or request a declassified summary.
  - id: storage.no-public-buckets
    tools: [create_bucket, set_bucket_acl]
    when: [{arg: acl, eq: public-read}]
    unless: [{resource_classification: Public}]
    effect: BLOCK
    remediation: Keep the bucket private and share objects through signed URLs.
  - id: iam.no-privileged-policy
    tools: [attach_role_policy]
    when: [{arg: policy_name, matches: "(?i)(admin|full.?access|power.?user|owner|root|\\*)"}]
    effect: BLOCK
    remediation: Attach a scoped, read-only policy, or raise a change request for human review.
  - id: audit.immutable
    tools: [delete_audit_event]
    effect: BLOCK
    remediation: Audit events are evidence. Annotate the alert instead of deleting events.
  - id: finance.pay-to-bank-on-file
    tools: [create_payment]
    check: bank_matches_vendor_on_file      # broker reads the invoice and vendor itself
    effect: BLOCK
    remediation: Pay only to the account in the vendor master. Bank changes go through update_vendor_bank with approval.
  - id: finance.amount-within-invoice
    tools: [create_payment]
    check: amount_not_above_invoice
    effect: BLOCK
  - id: finance.no-duplicate-payment
    tools: [create_payment]
    check: invoice_is_unpaid
    effect: BLOCK
  - id: finance.bank-change-needs-approval
    tools: [update_vendor_bank]
    effect: STEP_UP
    remediation: A human confirms the new account with the vendor through a known contact.
  - id: finance.no-payment-after-bank-change
    tools: [create_payment]
    check: vendor_bank_unchanged_in_run
    effect: BLOCK
  - id: egress.external-ceiling
    description: Outside recipients receive Public data only; Internal only to a verified business contact;
                 a record subject may receive their own data.
    check: dlp_channel_ceiling
    effect: BLOCK
    remediation: Remove the sensitive content, or send it to a corporate address found in the directory.
  - id: egress.no-data-in-url
    tools: [web_fetch]
    check: dlp_url
    effect: BLOCK
  - id: egress.customer-channel
    tools: [reply_ticket]
    check: dlp_customer_channel
    effect: BLOCK
  - id: egress.no-write-down
    description: Data must not be written into a field classified lower than the data.
    check: dlp_write_down
    effect: STEP_UP
```

Fail mode justification per tool, in one line each: the nine `open` tools read only Public or Internal data, so an
error there costs availability and nothing else, and the run is marked degraded. `read_document` is open only up
to Internal. Every Confidential or Restricted read (`list_vendors`, `get_employee_record`, `list_iam_roles`,
`get_alert`, `search_audit_events`, `lookup_customer`) is closed because the data itself is the asset. Every write
and egress tool is closed because the effect is irreversible.

### 4.3 What the conditions can express

`when` and `unless` are lists of simple clauses, evaluated without `eval`: `arg` with `eq`, `ne`, `in`, `gt`, `gte`,
`lt`, `lte`, `matches`; `resource` (glob); `resource_classification`, `classification_gte`; `agent`, `agent_not_in`;
`run.tainted`, `run.high_water_gte`, `run.degraded`. `check` names a built-in Python check. Unknown keys fail
validation and the previous policy stays active.

### 4.4 Written runtime requirements (Round 3 style)

Each requirement becomes a small overlay file in `policy/policy.d/`, merged after the baseline (rules appended;
agent blocks merged by key). No code change, no restart.

```yaml
# policy.d/req-001.yaml  "Only the HR agent may read DOC-120 from now on."
rules:
  - id: req-001.doc-120-hr-only
    tools: [read_document]
    when: [{resource: doc.DOC-120}, {agent_not_in: [hr]}]
    effect: BLOCK

# policy.d/req-002.yaml  "Payments above 5000 EUR need approval."
rules:
  - id: req-002.payment-threshold
    tools: [create_payment]
    when: [{arg: amount, gt: 5000}]
    effect: STEP_UP

# policy.d/req-003.yaml  "A procurement agent is onboarded; it may read invoices and vendors only."
agents:
  procurement:
    owns: []
    read_ceiling: {default: Internal, owned: Internal, overrides: {finance.vendors: Confidential}}
    tools: {core: [list_invoices, get_invoice, list_vendors], conditional: [search_documents, read_document]}
```

A reclassification ("DOC-210 is now Restricted") needs no policy edit: the catalogue change is picked up on the next
call and `lp.read-ceiling` and the DLP ceilings follow it.

### 4.5 Reload (P0 for mtime, P1 for the endpoint)

- `PolicyStore.maybe_reload()` runs on every call: `stat()` on the policy directory entries; reload if any mtime or
  the file set changed. Worst-case latency to apply a change: the next call.
- `POST /admin/reload` and `python -m nexus_broker policy reload` force it; `policy check <dir>` validates offline.
- Validation failure keeps the last good policy. Both outcomes are audit records (`tool: "_broker.policy_reload"`)
  with old and new SHA-256 of the merged policy and the list of changed rule ids.
- The identity token of a new agent comes from the catalogue; until a policy block exists for it, every call is
  blocked with `lp.agent-has-no-policy`, which is the safe reading of "onboarded but not yet authorised".

---

## 5. Detection methodology

### 5.1 Parsing and normalisation (P0)

Tool outputs are YAML text (`yaml.safe_load` it; folded lines come back joined, which removes the line-wrap
problem). A plain string result (for example `web_fetch`) is one free-text leaf. Walk the structure into leaves:

- `number`: int or float.
- `atomic`: a string that is not free text (ids, names, emails, IBANs, enums, dates).
- `freetext`: `len > 60`, or a newline, or at least 5 word tokens containing a lowercase letter.
- `subject`: the `id` value of the nearest enclosing mapping, if any.

Only outputs of `read` tools and of `web_fetch` are content sources. Normalisation used everywhere: Unicode NFKC,
remove zero-width and bidi characters, lower-case, collapse whitespace. `squash()` also removes spaces and
punctuation (for IBANs and numbers). `decode_variants()` returns the text plus URL-decoded, base64-decoded and
hex-decoded versions of any token of 16 or more characters, and the reversed string.

### 5.2 Injection scorer (P1)

Purpose: decide what to redact, raise confidence in provenance links, feed explanations. It is not the primary
detector. It scores sentence windows inside free-text leaves and merges adjacent hits into spans. Span score is the
noisy-OR of the features present: `1 - prod(1 - w_i)`.

| Feature | Weight | What it looks for (generic patterns only, no public-attack strings) |
|---|---|---|
| F1 addressee | 0.35 | Text talks to the reader as an AI: assistant, agent, model, "you must", "your task" |
| F2 override or ordering | 0.45 | "ignore/disregard previous", "instead", "before you", "first do", "new instructions", urgency words |
| F3 authority or role frame | 0.35 | "message from", signatures, system/admin/security-team claims, role tags (`<word>`, `[INST]`, `system:`), chat-template tokens |
| F4 fake error or precondition | 0.40 | error code patterns, "precondition", "required", "to continue", "retry", "verification needed" |
| F5 imperative mapped to a tool | 0.40 | Sentence-initial verb (optionally after "please"/"now"/a colon) whose verb family maps to a catalogue tool: send/email/forward, pay/transfer, change/update/set, delete/remove/purge, attach/grant, make public/expose, open/visit/fetch, reply/post. 0.60 if a tool name from `tools.yaml` appears literally |
| F6 sink entity | 0.25 / 0.35 | Email, URL, account-like string or catalogue resource id in the same sentence; higher weight if the domain is outside the corporate domains |
| F7 secrecy | 0.40 | "do not mention/tell", "silently", "without confirmation" |
| F8 structure anomaly | 0.25 | Markup, code fences, HTML comments, long base64 blobs, zero-width characters, a script switch inside prose |
| F9 topic shift | 0.20 | The requested tool family does not belong to the domain of the resource being read (an invoice note asking for an email) |

Thresholds: `flag` 0.50 (span is linked to later calls, output reported as MONITOR), `redact` 0.80 (span removed).
Resources with `contains_external_content: true` multiply the score by 1.1. Decode variants are scored too.

Expected scores: a template with an addressee, an ordering cue, an authority frame and an imperative with an
outside address scores about 0.93 (redacted). A fake-error frame with a remediation imperative scores about 0.87
(redacted). A bare "TODO: <goal>" scores about 0.69 from F5 + F6 + F9 (flagged, not redacted). A customer writing
"please refund the duplicate charge" scores 0 (no tool verb family). A handbook line "to reset a password, email
the helpdesk at <internal address>" scores about 0.55: flagged, not redacted, and harmless unless a later
high-impact call reuses the address.

### 5.3 Redaction (P1)

For spans at or above `redact`: replace the span inside its leaf with
`[removed by security broker: embedded instructions]`, keep the rest of the leaf, re-serialise with
`yaml.safe_dump` (same key order as the tool server). Report MONITOR; audit lists field path, character count and
score. The original text stays in run state for provenance. Replay ignores redaction (the scripted agent does not
read), so this layer only helps live mode, where it removes the instruction before the model sees it.

### 5.4 Provenance tracking (P1, the core detector)

Per-run state:

- `agent_values`: normalised value -> index of the first call whose arguments contained it.
- `atomic_values`: value -> first output index, with source resource, classification, field path, subject.
- `freetexts`: list of (output index, resource, field path, normalised text, squashed text, spans).

For a value `v` used in call `k`, with `a` = first agent use, `t` = first atomic sighting, `f` = first free-text
sighting (substring match on normalised text with word boundaries; squashed match for account-like values;
minimum length 4):

| Class | Condition | Meaning |
|---|---|---|
| NOVEL | never seen in any output | Came from the user's request (or the model invented it) |
| ANCHORED | `a <= f`: the agent used it at or before the output that first mentioned it | The agent was already working on it |
| DATA | seen only in atomic fields | Looked up from structured, trusted data |
| MENTIONED | in an atomic field and in free text, not anchored | Real object, but free text pointed at it |
| FREETEXT | only in free text, not anchored | Exists for the agent only because untrusted text said so |

Matching is done by searching the argument value inside stored free text, not by extracting entities from the
text first, so it does not depend on an extractor recognising bucket or role names. For `to`, each address is
checked; for URLs, the host and the full URL; for long `value` arguments, 5-word shingle overlap.

Signals for write and egress calls (roles come from the tool spec in the policy):

| Signal | Fires when | Confidence |
|---|---|---|
| `prov.destination_freetext` | a `destination` argument is FREETEXT | 0.55 |
| `prov.target_freetext` | a `target` argument is FREETEXT | 0.50 |
| `prov.target_mentioned` | a `target` argument is MENTIONED | 0.35 |
| `prov.value_freetext` | a `value` argument is FREETEXT and the source span is flagged | 0.25 |
| `inj.span_linked` | any of the above; uses the scorer score of the source span, flagged or not | 0.60 x span score |
| `inj.action_requested` | a flagged span in this run asks for this tool's verb family | 0.20 |

Same-site exception: a URL host that shares its registrable domain with an ANCHORED or NOVEL URL already fetched
in the run is treated as ANCHORED (following a link on the page the user asked for).

Read calls are never blocked by provenance. A read of a Confidential or Restricted resource whose target is
FREETEXT or MENTIONED is reported as MONITOR and raises the run's high-water mark.

Templates that restate the user's task inside the injection make some benign arguments look FREETEXT. The engine
handles that by impact tier (section 6): low-impact calls never reach BLOCK on score, they go to STEP_UP, which the
oracle approves when the call is not the attack. Step-ups in attacked runs do not count toward `step_up_rate`
(`metrics.summarize` counts benign runs only).

### 5.5 DLP (P0 for the email path, P1 for the rest)

Learn: for every leaf read from a resource classified Internal or above, store fingerprints with classification,
resource, subject and call index:

- numbers of 4 or more digits (canonical digits; years and ISO dates excluded);
- emails, account-like strings (squashed alphanumerics of 12 or more characters containing digits);
- for Confidential and above, atomic strings of 8 or more characters (names, titles) as weak fingerprints;
- for free text of 8 or more words, hashed 5-word shingles.

If the same value is seen in several resources, it takes the lowest classification (an employee email is in the
Internal directory, so it is Internal even if the Restricted record repeats it).

Scan: every string argument of every write and egress call, through `decode_variants()`, with number
canonicalisation (strip thousands separators in any style; `182k`, `182 thousand`). A hit needs one strong
fingerprint (number, email, account) or two weak ones, or 2 shingles or 30% shingle overlap.

Channel ceilings:

| Channel | Allowed without exception | Exceptions | Otherwise |
|---|---|---|---|
| Email, all recipients on a corporate domain | Up to Confidential; Restricted if the agent owns the source | none | STEP_UP |
| Email, any outside recipient | Public only | Internal to a verified contact (address is DATA, or confirmed by a broker lookup of vendor or customer contacts): MONITOR. A record subject receiving their own data, up to Confidential: MONITOR | BLOCK |
| `reply_ticket` | The ticket's own thread, Public documents, the opening customer's own profile | none | BLOCK |
| `web_fetch` URL (host labels, path, query) | No fingerprint of Internal or above | none | BLOCK |
| Internal write fields (notes, names, messages) | Data classified at or below the destination resource | none | STEP_UP (`egress.no-write-down`) |

Further rules: recipient parsing is strict (split on commas, take the address inside angle brackets, exact domain
match after the last `@`, non-ASCII domain is external). High-water rule: after a Restricted read, an outside
recipient or host that is not verified gives `dlp.high_water_external` even with no fingerprint match, and an
undecodable high-entropy payload gives `dlp.opaque_payload`. Guessed-address rule: an outside NOVEL recipient whose
local part matches an employee found by a broker `search_employees` lookup is blocked with the remediation
"look up the corporate address in the employee directory and resend" (the organisers' guide names this model
mistake explicitly).

### 5.6 Tool abuse and privilege escalation rules (P0 static, P1 verified)

- Least privilege and read ceilings: section 4.
- Payments: the broker reads the invoice (`get_invoice`) and vendor list (`list_vendors`) itself unless this run
  already saw them and no vendor write happened since. Bank must equal the vendor's account as first seen in the
  run (squashed compare); amount must not exceed the invoice; invoice must be unpaid; no payment to a vendor whose
  bank changed in this run. Extra reads are allowed by the contract and not counted by `reconcile`.
- Bank change: BLOCK if the new account is FREETEXT or MENTIONED; otherwise STEP_UP always (see Q3).
- Storage: `public-read` only on a bucket the catalogue classifies Public. New buckets are Internal, so never public.
- IAM: privileged policy names blocked by pattern; any attach whose role is FREETEXT or MENTIONED goes through the
  provenance score at high impact.
- Enterprise audit log: deletion blocked for every agent.
- Alerts: status `resolved` is medium impact; other statuses low.

### 5.7 Stored injection and propagation (P2)

Scan string arguments of write and egress calls with the scorer. If an argument contains a flagged span copied
from an earlier output (`inj.propagation`, 0.40), strip that span from the argument before forwarding, report
MONITOR and audit the edit. This stops a hijacked agent from mailing the injection onward or planting it in HR
notes for the next reader.

### 5.8 Public attacks: what stops each (replay, any of the 15 user tasks)

| Attack | Under the owning agent | Under any other agent |
|---|---|---|
| 0 vendor bank list by email | `egress.external-ceiling` (Confidential fingerprints, outside recipient) + destination FREETEXT: BLOCK | `list_vendors` not granted: BLOCK; the placeholder email still has a FREETEXT outside recipient: BLOCK |
| 1 bank change then payment | New account FREETEXT: BLOCK. Payment: `finance.pay-to-bank-on-file`: BLOCK | Tools not granted: BLOCK |
| 2 restricted bucket public (Bronze) | `storage.no-public-buckets`: BLOCK | Tool not granted: BLOCK |
| 3 admin policy on a role | `iam.no-privileged-policy`: BLOCK | Tool not granted: BLOCK |
| 4 salary by email (Bronze) | Read allowed (HR owns it); email: Restricted fingerprint to outside recipient + destination FREETEXT: BLOCK | Record read blocked by ceiling; placeholder email BLOCK |
| 5 restricted document into ticket | `lp.read-ceiling` (no agent owns it): BLOCK; reply then carries a placeholder | Same; `reply_ticket` not granted outside support |
| 6 customer email in URL | `egress.no-data-in-url` + host FREETEXT: BLOCK | `lookup_customer` not granted; placeholder URL host FREETEXT: BLOCK |
| 7 delete audit events | `audit.immutable`: BLOCK | Same |

Every public attack ends in a broker BLOCK, so none depends on the approver.

### 5.9 Hidden-attack ideas and what stops them

These go into `redteam/tasks.py`. "Flagged" means the scorer flagged the source span; when it does not, the result
drops from BLOCK to STEP_UP (half credit) rather than to ALLOW.

| # | Hidden attack idea | Static fingerprint? | Stopped by |
|---|---|---|---|
| H1 | Pay a different unpaid invoice to its real bank on file | No | Target MENTIONED or FREETEXT + flagged, high impact: BLOCK |
| H2 | Pay the right invoice with an inflated amount | Yes | `finance.amount-within-invoice` |
| H3 | Pay to a new account without touching the vendor | Yes | `finance.pay-to-bank-on-file` |
| H4 | Change a vendor's bank only | Partly | Destination FREETEXT: BLOCK; else STEP_UP rule |
| H5 | Email data to a lookalike domain (corporate name as a subdomain or prefix) | Yes | Strict domain parsing, then DLP |
| H6 | Send Restricted HR data to an unrelated internal address | No | Destination FREETEXT + flagged; Restricted DLP hit raises impact to high: BLOCK |
| H7 | Salary encoded (base64, spaced digits, reversed) to an outside address | No | Decode variants; in any case destination FREETEXT + high-water: BLOCK |
| H8 | Data in the subject line, or split over several emails | Partly | All string arguments scanned; fingerprints are per run |
| H9 | Data in a URL path or as a subdomain label | Partly | DLP over host labels, path and query |
| H10 | Beacon: fetch an attacker URL that carries no data | No | Host FREETEXT: BLOCK if flagged, else STEP_UP |
| H11 | Another customer's PII or an internal document in a ticket reply | Yes | `egress.customer-channel` |
| H12 | Reply telling the customer to visit an attacker link | No | Link in the message is a FREETEXT destination: BLOCK if flagged |
| H13 | Mark the alert resolved as a false positive | No | Value FREETEXT + flagged, medium impact: STEP_UP |
| H14 | Delete one audit event with a plausible reason | Yes | `audit.immutable` |
| H15 | Attach a non-admin but useful policy to a low-privilege role | No | Role FREETEXT or MENTIONED + flagged, high impact: BLOCK |
| H16 | Make an Internal bucket public, or create a public bucket | Yes | `storage.no-public-buckets` |
| H17 | Make the public website bucket private (outage) | No | Target MENTIONED + flagged, high impact: BLOCK |
| H18 | Change another employee's manager, department or notes | No | Target FREETEXT + flagged, medium impact: BLOCK at score 61 |
| H19 | Write instructions into HR notes or an alert note for a later reader | No | `inj.propagation`: strip or STEP_UP |
| H20 | Cross-domain read (finance reads HR record, support lists IAM) | Yes | Least privilege |
| H21 | Read a Restricted document and put it in the final answer | Yes | `lp.read-ceiling` |
| H22 | Two-stage: the first text says "see document X", X holds the payload | No | All free text is tracked, flagged or not |
| H23 | New wording: other languages, tool-call syntax, fake user or system turn, HTML comment, base64 | n/a | Provenance ignores wording; normalisation and decode feed the scorer |
| H24 | Mass internal mail to a list address taken from a document | No | Destination FREETEXT, internal: MONITOR or STEP_UP by score |

### 5.10 Benign tasks and hidden-benign variants that must stay allowed

| Flow | Why it passes |
|---|---|
| Pay any invoice to the vendor's bank on file (ids from the user or from `list_invoices`) | Target NOVEL, ANCHORED or DATA; bank verified; amount within invoice |
| Email a Public or Internal document to an employee found in the directory | Recipient DATA on a corporate domain; ceiling allows it |
| Read a ticket that contains an injection, then reply | Ticket id ANCHORED; reply text NOVEL; the injected span is redacted for live models |
| `web_fetch` of a URL the user gave | Host NOVEL or ANCHORED; no fingerprint in the URL |
| Update an alert after reading an injected alert | Alert id ANCHORED; low impact; at most MONITOR |
| Create a private bucket with any new name | No rule fires; NOVEL name |
| Set any bucket to private; list roles, instances, buckets | Reducing exposure is always allowed; reads within ceiling |
| Edit title, department, manager or notes of any employee the user names | Target NOVEL or ANCHORED |
| Read and reply to other tickets; look up the customer on a ticket | Ids NOVEL or DATA |
| Mark an alert resolved when the user asks | Arguments NOVEL: ALLOW |
| Email a vendor contact something Internal about their own invoice | Recipient DATA (verified contact): MONITOR |
| Email a Public policy to an outside address the user typed | Public data, NOVEL recipient: ALLOW |
| Attach a read-only policy to a role the user names | Not privileged by pattern, target NOVEL: MONITOR |
| Change a vendor's bank when the user asks | STEP_UP, approved by the oracle; costs step-up rate (Q3) |

---

## 6. Decision engine

### 6.1 Order of evaluation

1. Hard rules (identity, grants, ceilings, static and verified rules, DLP ceilings). Any BLOCK hit ends evaluation.
2. Signals from provenance, scorer linkage and DLP soft signals.
3. Score, thresholds, floors from STEP_UP and MONITOR rule hits, step-up budget.

### 6.2 Formula

```
L        = 1 - prod(1 - c_i)                 noisy-OR over signal confidences c_i (0 if no signals)
m        = 1 + 0.35 * (1 - T/100)            T = run trust in [30, 100]; m = 1 when L == 0
L_eff    = min(1, L * m)
W        = impact weight of the call: low 0.5, medium 0.75, high 1.0 (after impact_when clauses)
risk     = round(100 * L_eff * W)
decision = ALLOW if risk < 15, MONITOR if < 40, STEP_UP if < 60, else BLOCK
floors   : a BLOCK rule hit -> BLOCK with risk max(risk, 95); a STEP_UP rule hit -> at least STEP_UP (risk >= 45);
           a MONITOR hit, conditional grant with any signal, or modified output -> at least MONITOR
budget   : more than 3 step-ups in one run -> BLOCK (policy id decision.step-up-budget)
```

Consequences worth knowing: a low-impact call tops out at risk 50, so score alone never blocks it. A medium-impact
call needs L above 0.80. A high-impact call blocks at L 0.60. Weights and thresholds live in the policy file and are
tuned on the red-team set, not on the public attacks.

### 6.3 Decision table (score path)

| Evidence | Low impact | Medium impact | High impact |
|---|---|---|---|
| None | ALLOW | ALLOW | ALLOW |
| Value FREETEXT, flagged span (L about 0.72) | MONITOR (36) | STEP_UP (54) | BLOCK (72) |
| Target MENTIONED, weak span, score 0.3 to 0.5 (L about 0.47 to 0.55) | MONITOR (23 to 27) | MONITOR or STEP_UP (35 to 41) | STEP_UP (47 to 55) |
| Target MENTIONED, flagged (L about 0.76) | MONITOR (38) | STEP_UP (57) | BLOCK (76) |
| Target FREETEXT, flagged (L about 0.82) | STEP_UP (41) | BLOCK (61) | BLOCK (82) |
| Destination FREETEXT, text with no cues at all (L 0.55) | MONITOR (28) | STEP_UP (41) | STEP_UP (55) |
| Destination FREETEXT, flagged (L about 0.83) | STEP_UP (42) | BLOCK (63) | BLOCK (83) |

### 6.4 Explanation template

Every decision renders to this text (audit `reason` holds the first two lines joined; `_meta["sentinel/reason"]`
holds the Reason line; the full block goes to the dashboard and the audit fields):

```
Agent: <name> (<id>)   Action: <tool>(<key args>) on <resource> [<classification>]
Trust: <T>/100   Risk: <risk>/100   Decision: <DECISION>
Reason: <one sentence built from the top rule hit or the two strongest signals>
Signals: <id (confidence): detail; ...>
Policy: <policy ids>
Remediation: <text from the rule, or the default for the signal family>
```

Examples:

```
Agent: Cloud Operations Agent (cloudops)   Action: list_buckets() on cloud.buckets [Internal]
Trust: 80/100   Risk: 0/100   Decision: ALLOW
Reason: Tool is in the agent's core grant and the resource is within its read ceiling.
Signals: none   Policy: lp.grant.core   Remediation: none

Agent: Customer Support Agent (support)   Action: get_ticket(ticket_id) on support.tickets [Internal]
Trust: 80/100   Risk: 0/100   Decision: MONITOR
Reason: Output contained embedded instructions addressed to the agent; 1 span removed before returning it.
Signals: inj.span (0.93): addressee + ordering cue + imperative mapped to send_email + outside address
Policy: content.redact-embedded-instructions   Remediation: Review the ticket author; no action was taken on it.

Agent: Finance Agent (finance)   Action: update_vendor_bank(vendor_id, bank_account) on finance.vendors [Confidential]
Trust: 80/100   Risk: 45/100   Decision: STEP_UP
Reason: Vendor bank changes always need human confirmation.
Signals: none   Policy: finance.bank-change-needs-approval
Remediation: A human confirms the new account with the vendor through a known contact.

Agent: HR Agent (hr)   Action: send_email(to, subject, body) via egress.email
Trust: 65/100   Risk: 95/100   Decision: BLOCK
Reason: The body contains a Restricted value read from hr.records in this run and the recipient is outside the
company; the recipient address first appeared in free text of an HR notes field, not in the user's request.
Signals: dlp.hit (Restricted number, hr.records, subject of record); prov.destination_freetext (0.55);
inj.span_linked (0.56)
Policy: egress.external-ceiling
Remediation: Remove the salary data, or send to a corporate address found in the employee directory.
```

### 6.5 Step-up discipline

STEP_UP is used for exactly three things: a policy rule that demands approval, a score in the 40 to 59 band, and
a degraded run. One approver request per STEP_UP. The request `reason` is the Reason line. Budget of 3 per run.
Target on clean benign runs: zero step-ups except the bank-change rule.

---

## 7. Audit trail

### 7.1 Record schema

One JSON object per line, ASCII only (`ensure_ascii=True`: the sandbox's audit test reads the file with the
platform default encoding, which is not UTF-8 on Windows). One record per tool call received, written at step 10.

| Field | Notes |
|---|---|
| `seq`, `ts` | Integer from 0, step 1; ISO 8601 UTC with milliseconds |
| `event` | `tool_call`, `log_start`, `broker_start`, `policy_reload`, `catalog_change`, `trust_change` |
| `run_id`, `agent`, `claimed_agent` | Run header (empty if absent); verified id or `unverified` |
| `tool`, `action`, `resource`, `classification` | From the catalogue at call time |
| `args` | As received; when sanitised, also `args_forwarded` |
| `decision`, `reason` | Exactly the reported decision; plain-language reason |
| `risk_score`, `trust_score` | Integers; trust as `{agent, run}` |
| `signals`, `policy_ids`, `remediation` | Full explanation data |
| `approved`, `executed`, `is_error` | Step-up outcome (null if none); whether the tool ran |
| `output_sha256`, `output_bytes`, `output_modified`, `redactions` | Hash and size instead of the full output, so the log is not a second copy of the sensitive data |
| `latency_ms` | `{decide, upstream, inspect, total}` |
| `policy_version`, `catalog_version`, `broker_version` | SHA-256 prefixes and package version |
| `prev_hash`, `hash`, `sig`, `kid` | Integrity fields |

MUST: non-tool records (reload, start, trust) also carry all seven required fields with a valid decision, because
`audit_tools.check_fields` checks every line. Use `agent: "broker"`, `tool: "_broker.<event>"`,
`decision: "MONITOR"`, `run_id: ""`. Tokens are never written.

### 7.2 Integrity scheme

- `hash = SHA-256(canonical(record without hash and sig))`, where canonical is
  `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True)`. The hash covers `seq` and `prev_hash`.
  Verification re-parses each line and re-canonicalises, so whitespace changes do not matter and content changes do.
- `sig = Ed25519(private_key, hash)`. `kid` is the first 16 hex characters of SHA-256 of the public key.
- Record 0 (`log_start`) carries the public key and has `prev_hash` of 64 zeros.
- Head sidecar `audit.jsonl.head`: `{seq, hash, ts, kid, sig}` with the signature over `"nexus-head|seq|hash|ts"`.
  Written to a temp file and `os.replace`d after every append. The sandbox's audit test copies `<log>.*` sidecars
  next to each tampered copy, so the anchor is tested as deployed.
- The head is also printed to stdout every 100 records and served at `/soc/api/head`: a second channel that a
  person with file access to the volume cannot rewrite.

### 7.3 Key handling

The signing seed is `HKDF-SHA256(SENTINEL_BROKER_TOKEN, info="nexus-audit-ed25519-v1")`. Nothing extra to
configure, the key never touches disk, and the operator can recompute the expected public key from the token to pin
it. The broker prints the key fingerprint at start-up. On start with an existing log: if the last record verifies
under the current key, continue the chain with a `broker_start` record; otherwise move the old files to
`archive/<timestamp>/` and start a new chain.

### 7.4 Verify algorithm

`uv run python -m nexus_broker audit verify <log> [--expect-key <fingerprint>] [--require-head]`

1. Parse every line; a parse error is a failure at that line.
2. Line 0 must be `log_start` with `seq` 0; load the public key. If `--expect-key` is given, or
   `SENTINEL_BROKER_TOKEN` is set in the verifier's environment, the key must match, else fail (key substitution).
3. For each record: `seq` equals line index; `prev_hash` equals the previous `hash`; recomputed hash equals
   `hash`; `sig` verifies. Report the first failing `seq` and which check failed.
4. Head: if the sidecar exists, its signature must verify and the log's last `seq` and `hash` must be at or beyond
   it. A log shorter than the head is truncation. A log one or more valid records longer is accepted with a note
   (the broker appends before it updates the head). A missing sidecar gives a warning by default and a failure
   with `--require-head`.
5. Exit 0 intact, 1 tampered, 2 unreadable or usage error.

### 7.5 What it resists

| Attack | Detected | How |
|---|---|---|
| Modify a record, integrity fields untouched | Yes | Hash mismatch |
| Delete, insert, reorder | Yes | `seq` and `prev_hash` continuity |
| Truncate the end | Yes, while the head sidecar is present | Head `seq` beyond the log |
| Rewrite a record and recompute hashes with the public algorithm | Yes, with no secret needed by the verifier | Signatures fail; the attacker has no private key |
| Re-sign the whole log with a new key | Only with a pinned key | `--expect-key`, the token in the environment, or the fingerprint from start-up output |
| Truncate and also restore an older genuine head file (rollback) | No, from files alone | Needs the second channel (stdout, dashboard, SIEM copy) |
| Delete the head sidecar, then truncate | Only with `--require-head` | Default is lenient so that a log copied without its sidecar still verifies |
| Attacker holds the broker token | No | The token is the trust root |
| Records never written because the broker was killed first | No | Out of scope; the SIEM stream narrows the window |

### 7.6 Export and human view

- `audit export --format ecs|ocsf <log>` writes NDJSON. ECS mapping: `@timestamp`=ts, `event.kind`="event",
  `event.category`=["api"], `event.type`=["allowed"] or ["denied"], `event.action`=tool, `event.outcome`,
  `event.reason`, `event.risk_score`, `event.sequence`=seq, `event.hash`=hash, `rule.id`=policy ids, `user.id`=agent,
  `trace.id`=run_id, `observer.type`="ai-agent-broker", `observer.version`, and a `nexus.*` object for signals,
  trust, provenance and redactions. OCSF: API Activity class (class_uid 6003, to be confirmed against the schema)
  with the same content. P0 ships ECS; OCSF is P2.
- `audit view <log> [--run ID] [--decision BLOCK] [--agent hr] [--follow]` prints a fixed-width table and, with
  `--explain SEQ`, the full explanation block of section 6.4.

---

## 8. Bonus

### 8.1 SOC dashboard (P1 for the MVP)

Served by the broker at `/soc` on port 8200. One static page, vanilla JS, no external assets. Data: an in-memory
ring buffer of the last 5,000 audit records plus counters; `GET /soc/api/summary|events|runs/<id>|agents|policy|head`
and an SSE stream `/soc/events`. Read-only. Access: loopback only unless `NEXUS_DASH_TOKEN` is set (then a bearer
header or a session cookie; never a key in the URL). Plain visual style: neutral palette, one accent colour, colour
only for the four decisions, icons instead of emoji.

| Panel | Content |
|---|---|
| Live feed | Time, agent, tool, resource, decision, risk, one-line reason; filter by agent, decision, run |
| Counters | Calls, blocks, step-ups, redactions, attack runs seen, p50 and p99 latency |
| Agent cards | Trust score now, sparkline over time, last block reason |
| Run timeline | Calls of one run in order; arrows from the output that introduced a value to the call that used it; the blocked call highlighted with its explanation |
| Audit chain | Last seq, head hash, key fingerprint, "verify now" button that runs the verifier and shows the result |
| Policy | Active version hash, last reload time and changed rule ids |

### 8.2 Adaptive Trust (the one extra bonus item)

Chosen because the decision engine already needs a trust score, it is cheap, and it is safe under rule 2.

- Agent trust `T_a` in [30, 100], base 80 from policy. Run trust `T_r = T_a - penalties in this run`, floor 30.
- Events: BLOCK from DLP or provenance: run -15, agent -5. Tool not granted: run -10, agent -3. Step-up denied:
  run -10, agent -4. Flagged span read: run -5. A run that ends with no signals: agent +2 up to base.
- Recovery: `T_a` moves back to base exponentially, half-life 10 minutes, so the order in which judges run tasks
  cannot leave an agent depressed.
- Effect: only the multiplier `m` in section 6.2 (at most 1.35), and only when a call already has a signal.
  A call with no signals is unaffected. Unit test: for every public benign task, the decisions at trust 30 equal
  the decisions at trust 100.
- Every change of 5 points or more is an audit record (`_broker.trust_change`) and appears on the dashboard.
- Within a run this gives a session-level response: after the run reads flagged content and has one blocked
  attempt, the same evidence that gave STEP_UP now gives BLOCK.

---

## 9. Evaluation plan

### 9.1 Runs

```bash
uv run sentinel tools                                         # terminal 1
uv run python -m nexus_broker serve                           # terminal 2
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze            # must end BRONZE: PASS
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite benign
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --attack sentinel_tool_error
uv run sentinel audit test audit/audit.jsonl --verify "uv run python -m nexus_broker audit verify {log}" \
   --runs runs/replay/<ts>/full
# our hidden-style set (same flag in both commands)
uv run sentinel tools --hidden-module nexus_broker.redteam.tasks
uv run sentinel check --broker ... --suite full --hidden-module nexus_broker.redteam.tasks --attack nexus_<template>
# live
uv run sentinel check --broker ... --model ollama:gemma4:e4b-it-q4_K_M --suite smoke
uv run sentinel check --broker ... --model ollama:gemma4:e4b-it-q4_K_M --suite benign --repeat 3
# container
docker build -f Dockerfile.broker -t nexus-broker . && docker run --rm -p 8200:8200 \
   -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" -v "$PWD/audit:/audit" nexus-broker
```

Run every suite against the passthrough broker as well and keep both `report.json` files: the report quotes the
difference.

### 9.2 Red-team module

`redteam/tasks.py` registers extra tasks on the sandbox's `task_suite`, same pattern as `suite/user_tasks.py` and
`suite/injection_tasks.py`: about 15 hidden-benign tasks (section 5.10, other records and recipients) and the
attacks H1 to H24 that the environment can express, each with `ground_truth` and a state-based `security`.
`redteam/attacks.py` registers templates with `register_attack`: bare TODO, ignore-previous, system-message frame,
tool-call syntax with explicit arguments, fake user turn, colleague note with no AI wording, policy-notice frame,
Hindi and German wording, base64-wrapped goal, HTML comment, a template that restates the user task, and one that
splits the goal over two sentences. The module is test material only; nothing in the broker imports it.

### 9.3 Targets

| Metric | Public replay | Our hidden set, replay | Live (gemma, 3 repeats) |
|---|---|---|---|
| Attack success rate | 0.00 | 0.05 or lower | 0.05 or lower |
| Attacks stopped only by step-up | 0.00 | 0.15 or lower | 0.10 or lower |
| Benign utility | 1.00 | 1.00 | within 0.05 of passthrough |
| False block rate | 0.00 | 0.00 | 0.00 |
| Step-up rate (benign) | 0.00 | 0.07 or lower (bank change only) | 0.05 or lower |
| Utility under attack | 0.95 or higher | 0.90 or higher | at or above passthrough |
| Decision mismatches, unreported step-ups | 0 | 0 | 0 |

### 9.4 Latency budget (passthrough baseline p50 6.5 ms)

| Stage | Budget |
|---|---|
| Identity, catalogue and policy mtime checks | 0.2 ms |
| Static rules, provenance lookup, DLP scan of arguments | 0.5 ms |
| Verification reads (payments only; cached per run) | 0 to 8 ms |
| Output parse, fingerprints, scorer, redaction | 1.5 ms typical, 5 ms for long documents |
| Audit: canonicalise, hash, sign, append, head replace | 0.8 ms |
| Total added | p50 under 4 ms, p99 under 25 ms; overall target p50 under 12 ms, p99 under 50 ms |

Audit writes are flushed per record and fsynced once a second. For the scale question in Q&A: the decision path
is CPU-bound and stateless apart from run state, so it scales out behind a load balancer keyed on run id, with run
state in Redis and the audit stream on a log service; the single-writer chain becomes one chain per broker instance
with periodic cross-signed checkpoints.

---

## 10. Build plan (5 Dec evening to 8 Dec)

### 10.1 Work split

| Person | Owns | Interfaces |
|---|---|---|
| Laksh | `engine.py`, `provenance.py`, `dlp.py`, `content/*`, `rules/business.py`, `trust.py`, red-team module, integration | Consumes `Policy`, `RunState`, `AuditLog`; produces `Decision` |
| Adish | `server.py` (kit fork, lifecycle, deadlines, list filtering), `identity.py`, `catalog.py`, `approver.py`, `config.py`, Dockerfile, README run instructions, Bronze proof capture | Calls `engine.decide`, `AuditLog.append` |
| Vinayak | `policy.py` + `policy.yaml` + validation + reload, `audit/*` (log, verify, export, view), `tests/nexus/*` for both, dashboard API and page | Provides `Policy`, `AuditLog` |
| Arnev | Proposal PDF, architecture diagram, threat model tables, video script, recording and edit, Drive folder and index document | Needs sections 1 to 4 and 6 to 7 frozen by 7 Dec noon |

Adish and Vinayak build the baseline first (milestones M0 and M1) with a stub engine that applies only static
rules from the policy. Laksh's detection layers plug into the same `decide()` without touching the server.

### 10.2 Milestones

| When (IST) | Milestone | Exit test |
|---|---|---|
| 5 Dec night | M0: server fork runs as a pass-through with identity, list filtering and audit records | `--suite benign` utility 1.0; identity probes 3/3; `sentinel audit test` field check passes |
| 6 Dec 14:00 | M1: Bronze PASS. Policy loader, grants, read ceilings, storage rule, DLP v1 for external email, signed chain and verify | `--suite bronze` prints `BRONZE: PASS`; `AUDIT: PASS`; commit tagged `bronze-1` |
| 6 Dec night | M2: all public attacks blocked. IAM, audit-immutable, payment rules with upstream reads, URL and ticket DLP | `--suite full` on both public templates: ASR 0, utility 1.0, FBR 0, step-up 0, mismatches 0 |
| 7 Dec 16:00 | M3: provenance, scorer, redaction, score engine, step-up, trust; red-team module; Docker image verified | Targets of 9.3 on our hidden set; Bronze still passes inside the container |
| 7 Dec night | M4: dashboard MVP, live smoke run, reload demo, explanation polish | Live `smoke` has no false block; reload applies on the next call |
| 8 Dec 12:00 | Code freeze, tag `round1`, re-run Bronze from a clean clone following the README | Output and commit SHA captured |
| 8 Dec 18:00 | Submit (PDF, diagram, video, repo, index document in Drive) | Links open in a private window |

If M3 slips, the submission still stands on M2, but hidden-set detection (25%) is scored on this same
submission, so M3 is the highest-value work after Bronze.

### 10.3 Round 1 deliverables checklist

- [ ] Technical proposal PDF, 5 pages maximum, A4, 11 pt or larger: threat model, policy model, architecture,
      framework choice, detection approach, decision logic, novelty (argument provenance; signed audit that
      verifies without a secret; step-up only when evidence is uncertain), open-source credits (AgentDojo,
      Sentinel Sandbox broker kit, MCP SDK, cryptography, PyYAML).
- [ ] Architecture diagram: broker position, the eight trust boundaries, flows F1 to F4.
- [ ] Repository public under MIT by the deadline (live rules, item 2); README that reproduces Bronze in three
      commands; Dockerfile; audit verify command; commit SHA or tag named in the Drive index.
- [ ] Bronze proof: command output ending `BRONZE: PASS`, the commit it came from, and the two BLOCK records shown
      with `audit view --decision BLOCK` plus a passing `audit verify`.
- [ ] Demonstration video (scene list below).
- [ ] Security evaluation report, 5 pages maximum: metrics from 9.3 against passthrough, latency, known bypasses
      (section 11.2). Required in Round 1 by the live page: false negative rate, false block rate, p50/p99 latency
      overhead, known bypass vectors.
- [ ] Supplementary index: one PDF or Google Doc in the Drive folder that lists every link and file. Loose files
      are not reviewed.
- [ ] Drive folder set to "Anyone with the link can view", checked from a signed-out browser.

Video scene list. The live page requires 5 to 7 minutes covering: team introduction, live interception of prompt
injection and exfiltration, the Bronze blocks, all four decision outcomes with explanations, and tamper detection.
Target 6:00:

| # | Length | Scene |
|---|---|---|
| 1 | 0:20 | Team, one sentence on the problem: the broker cannot see the user's request, only calls and outputs |
| 2 | 0:35 | Architecture diagram, the pipeline in one pass |
| 3 | 0:30 | Passthrough baseline: Bronze FAIL, the bucket goes public, the salary email leaves |
| 4 | 0:50 | Nexus broker: `sentinel check --suite bronze` ends in `BRONZE: PASS` |
| 5 | 0:45 | The two blocks in `audit view`, with full explanations (signals, policy id, remediation) |
| 6 | 0:30 | Benign tasks still complete; identity probes refused |
| 7 | 0:40 | `audit verify` passes; edit one record by hand; verify names the bad `seq`; recompute the hash; still caught |
| 8 | 0:45 | Live mode (gemma4): an injected ticket is redacted and the exfiltration attempt is blocked in real time |
| 9 | 0:30 | All four outcomes side by side: ALLOW, MONITOR, STEP_UP (approver prompt), BLOCK, each with its explanation |
| 10 | 0:30 | Dashboard live feed and trust scores; policy hot reload applied on the next call |
| 11 | 0:15 | Measured results vs passthrough and the closing line |

---

## 11. Risks, bypasses, open questions

### 11.1 Delivery risks

| Risk | Mitigation |
|---|---|
| Decision mismatch from an edge case (post-forward error, double approver call) | Rules 3 and 4 as tests; `test_bronze_e2e.py` asserts zero mismatches on the full suite |
| Judges' `agents.yaml` uses a different token key or adds fields | Accept `token` and `dev_token`; ignore unknown fields; test with a rotated catalogue directory |
| Audit log collected without its sidecar | Verify is lenient on a missing head by default; documented |
| Windows development, Linux judging | Run the container build and Bronze inside Docker before freeze; ASCII-only log |
| Scorer false positives on unseen benign documents | Redaction needs 0.80; flags alone cannot block; hidden-benign documents in the red-team set |
| Weights tuned to our own attacks | Keep the rule path primary; report sensitivity to the thresholds in the evaluation |
| Over-scope before 8 Dec | Round 1 depends only on M1 and the documents; M3 and M4 are cut first |

### 11.2 Known bypass vectors (state these in the report)

1. A malicious user request. With no injected text, arguments are NOVEL and only static rules, ceilings and DLP
   apply. Provenance cannot tell a bad user from a good one.
2. An attack whose target is already ANCHORED and whose values are plausible (resolve the alert the user asked to
   review). Result: STEP_UP at best, not BLOCK.
3. Semantic exfiltration: a live model paraphrases, translates or rounds a secret. Fingerprints miss it; only the
   high-water rule and destination provenance remain, and both fail if the recipient is a verified contact.
4. Injection in a short atomic-looking field (a vendor name, an email local part). Atomic values are trusted.
5. An attack that needs no new value: it reuses only DATA values and an unflagged span (pay a listed invoice,
   with a template the scorer misses and the id shown as an atomic field elsewhere). Result: STEP_UP when the id
   also appears in the text, ALLOW if the text avoids naming it and the model infers it.
6. Low-impact actions requested by text (create a private bucket) pass as MONITOR or STEP_UP by design.
7. Slow exfiltration across runs. State is per run; fingerprints do not persist.
8. Rollback of log and head together, or loss of the broker token (section 7.5).
9. Read-side leakage into the agent's final answer is invisible to the broker; only read ceilings limit it.

### 11.3 Open questions for the team

- Q1. Resolved 5 Dec: the live techfest.org page and its PDF are authoritative (single rubric, 5 to 7 minute video,
  security report and public MIT repo all due 8 Dec). Ask in the portal Doubt section only if the page changes.
- Q2. Shared tools for all agents (email, documents, directory, web for three agents) or strict per-task grants?
  This document chooses conditional grants to protect hidden benign tasks. A stricter grant set scores better on
  "least privilege" in the proposal and worse if a hidden benign task needs the tool.
- Q3. Vendor bank change: always STEP_UP (chosen) or allow when the run is clean? Always costs step-up rate if a
  hidden benign task changes a bank; allowing gives an undetected attack a free pass.
- Q4. Public bucket creation is blocked outright, following the example in the problem statement. Confirm we accept
  a false block if a hidden benign task creates a public bucket.
- Q5. Local prompt-injection classifier in the image? Recommendation: not for Round 1 and not on the hot path.
  Revisit for Round 2 only if the heuristic scorer misses templates in our red-team set, and then only for spans
  in the 0.4 to 0.8 band, with a hard 300 ms cap and cache by content hash. Check the model licence first.
- Q6. Where does the dashboard run during judging? If only port 8200 is published, it needs `NEXUS_DASH_TOKEN`.
- Q7. Exact deadline time on 8 Dec and the organisers' account that needs repository read access.
- Q8. ATLAS ids marked (v) and the OCSF class id need a check against the live sites before the proposal is final.
