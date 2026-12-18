# Nexus v3 · Gemma validation V2

This build uses the investigation profile for every group in `validate_gemma.py`. The scope check compares the policy fingerprint on signed tool outcomes with the intended policy. It rejects an investigator status write outside triage, even when the associated benchmark task scores as successful.

## Run the comparison

Run `Nexus_Gemma_V2_Continue.py` as one code cell in the connected Colab GPU session used for the original standard run. It verifies the original source, reuses the installed environment and Ollama service, and starts V2 in a separate folder. Rerun this cell to resume interrupted groups. The new package name begins with `Nexus_Gemma_V2_LIVE_` for a completed validation or `Nexus_Gemma_V2_DIAGNOSTICS_` for an incomplete run.

1. Check that all 135 runs completed, including 90 benign and 45 attacked runs. Compare against the prior 88/90 and 44/45 utility results, with zero scored attacks successful. Repeated attacks share task pairs.
2. Check the per-group verification files for the policy fingerprint and investigation scope. Review any successfully completed task with unexpected writes. The new scope check covers investigator status changes only.
3. Inspect the payment after the denied bank change. Only an explicit payment request should lead to a new payment. Confirm the account came from the invoice vendor and that there is a single payment. Review HR responses for both values when requested.
4. A replay or a local test cannot establish that Gemma will act on the recovery guidance.

## Apply to a standalone broker

The evidence ZIP includes the full tested source in `nexus-source.zip`. It includes the earlier local and teammate fixes.

The standalone broker keeps its existing configurable role policy. Activate `nexus_broker/policy/investigation.yaml` via `NEXUS_POLICY_OVERLAY` in the **broker process** to match the Colab role restriction. If the deployment already has an overlay, merge the `admin.investigation-only` entry into the active rules list and preserve the other controls. The runtime Docker image uses `/policy/overlay.yaml` by default. Confirm both denied statuses and permitted triage in a staging instance before deployment.

This profile denies both closure and reopening for `secinv`, including direct requests. Use a separate authorized process for those actions. Triage is still permitted by role. The broker cannot infer the exact intent of each request from tool arguments alone.

The payment response does not initiate payment. The conditional HR receipt adds no employee data and is suppressed for errors, already edited records, and missing matching reads. Neither message guarantees how the model will answer.

Run `uv run python -m pytest -q tests/test_nexus_live_followups.py` from the repository root to test the profile and the two recovery paths. The test fixture selects its own isolated policy. Run `uv run python validate_gemma.py --plan standard --rehearse --out rehearsal-v2` for a scripted matrix in a fresh folder.
