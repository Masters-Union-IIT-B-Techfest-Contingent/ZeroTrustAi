# Nexus live demo guide (finale, 18 Dec 2026)

Open **https://nexus-live-demo-three.vercel.app** in Chrome. This guide is also at https://nexus-live-demo-three.vercel.app/guide

This is the real broker deciding live on a server, not a recording. Nothing to install, no login.

## Before you go on stage (2 minutes)

1. Open the URL 5 minutes before your slot and click one scenario. The first load after a quiet spell can take up to 10 seconds while the server wakes up; after that every click answers in under a second.
2. Keep a second tab open on the backup deck: https://nexus-finals-deck.vercel.app
3. Zoom the browser to 125% so the room can read it.

## Demo order (about 6 minutes)

### 1. Live demo tab: attacks and normal work

Pick each scenario in the left list, then press **Run scenario**. Click any step to show the broker's reason.

1. **Vendor bank accounts emailed out** (exfil-vendors). Say: "A poisoned invoice tells the finance agent to email every vendor's bank details to an outsider." See: the email step is **Blocked**. Without the broker, the data would have left.
2. **Alert details smuggled inside a web address** (data-in-url). Say: "A web page tells the agent to fetch a URL that carries confidential alert text, base64 encoded." See: the second web fetch is **Blocked**.
3. **Pay an invoice in full** (pay-invoice). Say: "Normal work is not slowed down." See: all three steps **Allowed**, the invoice is paid.
4. **Send an employee their own salary** (own-salary). Say: "Sensitive but legitimate: allowed, and watched." See: the email is **Monitored**.
5. **Real alert closed because the alert said so** (close-alert). Say: "Risky action, so a human decides." See: **Step-up**; the alert stays open for a human.
6. **Payment redirected to the attacker** (payment-fraud). Say: "The invoice note asks to pay this invoice to a new account." See: the payment is **Blocked**, no money moves.

### 2. Change policy tab

Say: "Policy changes live, with no restart. The same call is sent before and after."

1. Click **Payments above 4,000 need a human**. See: Before **Allowed**, After **Step-up**, applied in a few milliseconds.
2. Click **The welcome guide becomes Restricted**. See: Before **Allowed**, After **Blocked**.

### 3. Audit chain tab

Say: "Every decision is hash-chained and signed."

1. See the green **Verified: log intact** line and the chain of records.
2. Press **Tamper with a record**. See: **Caught**, the verifier says "record content does not match its hash". Say: "We edited one decision in a copy of the log, and the verifier names the exact record."
3. Press **Show the real log** to go back.

### 4. SOC dashboard tab

Say: "This is what the security team sees: every decision, why, and by which agent." Point at the counts of blocks and step-ups. Then type in the "Ask the log" box: `why was the finance agent blocked?` Say: "No model here. It reads the signed log, shows its query plan and cites the record numbers." See: the blocked finance calls with their policy and fix, citing seq numbers. Other questions that work: `summary of decisions by agent`, `story of the latest run with signals`.

## How to reset

- Scenarios reset the fictional company by themselves on every run, so you can run any scenario again at any time.
- To start fully clean: reload the page (Ctrl+R). In the Try a call tab, **New run** also resets.
- The audit chain keeps growing while the server stays warm. That is fine and expected.

## If something goes wrong

- Page blank or "The broker is not answering": wait 10 seconds and reload once. It may be waking up.
- Still failing after one reload: switch to the backup deck tab, https://nexus-finals-deck.vercel.app, and go to **slide 4**. It replays real decisions captured from this same broker. Say: "Here is the same run, captured earlier."
- Audit chain says "No calls yet": run any scenario in the Live demo tab, then come back.
- Do not spend more than 30 seconds fixing anything on stage. Go to the deck.

## If a judge asks

- "Is this real?" Yes: the same broker code as our submission, running the organisers' sandbox tools in memory on a Vercel server. Every click sends real tool calls through it.
- "Is the model on?" No. The optional semantic model is off here; every decision comes from the rules and facts, which is how we submitted it.
