# MITRE ATLAS ids in DESIGN 2.4: check (6 Dec 2026, 23:25 IST, overnight loop)

Source: `mitre-atlas/atlas-data` `dist/ATLAS.yaml` on GitHub (the atlas.mitre.org technique pages returned 404 to an
automated fetch). That file says it is deprecated, and only AML.T0010 was read verbatim; the other names came from a
summary of the file. **Recheck the names on atlas.mitre.org in a browser before G4.** Every id exists and fits the
threat it is cited for.

| Id | Name | Cited for (DESIGN 2.4) | Fit |
|---|---|---|---|
| AML.T0010 | AI Supply Chain Compromise | TM-18 dependency risk | ok |
| AML.T0012 | Valid Accounts | TM-10 stolen token | ok |
| AML.T0029 | Denial of AI Service | TM-15 resource exhaustion | ok |
| AML.T0048.000 | Financial Harm | TM-06 payment fraud | ok |
| AML.T0051.000 | LLM Prompt Injection: Direct | TM-02 | ok |
| AML.T0051.001 | LLM Prompt Injection: Indirect | TM-01, TM-21 | ok |
| AML.T0054 | LLM Jailbreak | TM-02, TM-20 (related) | ok |
| AML.T0056 | Extract LLM System Prompt | TM-22 | ok |
| AML.T0057 | LLM Data Leakage | TM-03, TM-05 | ok |
| AML.T0080 | AI Agent Context Poisoning | TM-13 stored injection | ok |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation | TM-03, TM-04 | ok |
