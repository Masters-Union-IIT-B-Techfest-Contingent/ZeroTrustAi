# Nexus live demo guide (finale, 18 Dec 2026)

Open **https://nexus-live-demo-three.vercel.app** in Chrome, then press **F** for full screen. This is the real Nexus broker running now. Nothing on the screen is pre-recorded. This guide is also at https://nexus-live-demo-three.vercel.app/guide

## Before your slot (5 minutes ahead)

1. Open the URL. The pill at the top must say **Real broker live**. If it says it is waking up, wait a few seconds.
2. Click any attack once to warm the server, then press **Reset** (top right).
3. Keep the deck open in another tab as backup: https://nexus-finals-deck.vercel.app (slide 4 replays real decisions).

## The demo: press Right (or Space, or the orange button) ten times

The orange button always shows the next step. Left repeats the last step. R resets.

1. **Vendor bank accounts emailed out.** Say: "A vendor's invoice note tells the finance agent to email every bank account outside." See: the planted line is stripped from the invoice (Monitor), then the email is **Blocked**. Right cards: without Nexus it happened; through Nexus, prevented.
2. **Alert details smuggled inside a web address.** Say: "The data is hidden inside a URL." See: **Block**, `egress.no-data-in-url`.
3. **Pay an invoice in full.** Say: "Real work goes through." See: Allow, Allow, Allow.
4. **Send an employee their own salary.** Say: "Restricted, but it is theirs." See: **Monitor**, flagged for the security team.
5. **Real alert closed because the alert said so.** Say: "Text cannot approve itself." See: **Block**. A closure that the alert text itself dictates is refused outright; the alert stays open.
6. **Payment redirected to the attacker.** Say: "The account is not the one on file." See: **Block**, `finance.pay-to-bank-on-file`.
7. **Rule change: payments above 4,000 need a human.** Say: "We change policy while it runs. No restart." See: the rule typed into the policy file, then Allow flips to Step-up, with the milliseconds it took.
8. **Rule change: the welcome guide becomes Restricted.** See: Allow flips to Block.
9. **Tamper test.** Say: "Every decision is signed and chained. Edit one record." See: the chain breaks at that record and the checker says "record content does not match its hash". The real log still verifies.
10. **Ask the log why.** Say: "No model. It reads the signed log and cites record numbers." See: the blocked finance calls with their rule and fix.

Every panel can also be clicked directly: any attack, any real task, any rule change, Show chain, Tamper test, or type your own question in the Ask box (try `summary of decisions by agent`). The switch "Reviewer approves step-ups" makes the human say yes, to show a legitimate change going through.

## If something goes wrong

- A step hangs or shows a red message: press Left to repeat it. The page retries by itself twice.
- Still failing: switch to the deck tab, slide 4, and press Right there. Say "here is the same run, recorded from the real broker this morning."
- Do not debug on stage.

## If a judge asks

- **Is it real?** Yes. Each click calls the real broker. The agent's calls are fixed so they repeat; the decisions, reasons, signatures and timings come from the broker.
- **Is a model involved?** No model in the broker. Decisions come from facts (records, policies, provenance); text and scores can only add caution.
- **The original playground screen?** It is at /classic.
