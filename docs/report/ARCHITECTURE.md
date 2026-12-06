# Nexus broker: architecture (draft for the proposal and report)

Drafted overnight 6-7 Dec 2026 from the code on `proposal/hybrid-engine-v3`. Arnev owns the final figures.

## Where it sits

```mermaid
flowchart LR
    subgraph Agents["5 Acme Global agents (LLM or replay)"]
        A1[Finance] & A2[HR] & A3[Cloud Ops] & A4[Sec Investigator] & A5[Support]
    end
    subgraph Broker["Nexus broker (container, port 8200, no internet)"]
        ID[Identity: token -> agent<br/>from catalogue agents.yaml]
        LIST[tools/list filtered<br/>to the agent's grants]
        ENG[Decision engine]
        INS[Output inspection<br/>fingerprints, provenance, redaction]
        AUD[(Signed hash-chained<br/>audit log /audit)]
    end
    TS[Acme Global tool server<br/>26 mock tools]
    AP[Step-up approver]
    A1 & A2 & A3 & A4 & A5 -- MCP + bearer token --> ID
    ID --> LIST
    ID --> ENG
    ENG -- verification reads<br/>(invoice, vendor master, ticket owner) --> TS
    ENG -- STEP_UP --> AP
    ENG -- ALLOW / MONITOR / approved --> TS
    TS -- output --> INS
    INS -- possibly redacted output --> A1
    ENG & INS --> AUD
```

## One call through the engine (DESIGN 6.1)

```mermaid
flowchart TD
    C[tools/call from agent] --> I{Identity verified?<br/>token and claimed agent agree}
    I -- no --> B0[BLOCK identity.unverified]
    I -- yes --> G{Tool granted?<br/>read ceiling ok?}
    G -- no --> B1[BLOCK lp.*]
    G -- yes --> H[Hard rules<br/>storage, IAM, audit immutability,<br/>finance verification, release / DLP,<br/>subject relation, outgoing text]
    H -- BLOCK --> B2[BLOCK with policy id,<br/>evidence, remediation]
    H -- floor --> O[Observation classes per argument<br/>NOT_OBSERVED, AGENT_FIRST, STRUCTURED_FIELD,<br/>REFERENCED_IN_TEXT, TEXT_ONLY]
    O --> K{Named combinations C1-C4}
    K -- BLOCK --> B3[BLOCK combo.*]
    K -- none / STEP_UP --> S[Ordinal risk score<br/>MONITOR or STEP_UP only, never BLOCK]
    S --> F[Worst of floors]
    F -- STEP_UP --> U{Budget left?<br/>3 per run}
    U -- no --> B4[BLOCK broker.step-up-budget]
    U -- yes --> AP[Approver bound to<br/>args hash]
    AP -- denied --> D[not dispatched]
    AP -- approved --> X[Dispatch]
    F -- ALLOW / MONITOR --> X
    X --> N[Inspect output: fingerprint Confidential and<br/>Restricted values with their record id,<br/>track observations, redact instruction-like text]
    N --> R[Audit record: decision, reason, policy ids,<br/>signals, risk, run trust display-only, hashes]
```

## Audit chain

Each record carries `prev_hash`, `hash` (SHA-256 over the canonical record) and an Ed25519 `sig` with key id
`kid`; a head sidecar (`audit.jsonl.head`) holds the last sequence number and hash so truncation is caught.
`python -m nexus_broker audit verify --strict` checks it; `audit export` writes ECS NDJSON; `audit view
--explain <seq>` prints one decision's full explanation.
