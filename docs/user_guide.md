# IncidentFlow User Guide

## Sign In

Open `http://127.0.0.1:5173` and sign in with an administrator or operator account.

## Submit an Alert

1. Open **Alert Webhook**.
2. Use a fixture or complete the alert fields.
3. Optionally keep **Auto-execute matching playbook** enabled.
4. Submit. The result includes the normalized alert and created case.

## Investigate a Case

Open **Case Timeline**, use search/severity/status/date filters, and select a case. The detail view shows decisions, execution steps, enrichment, containment, rollback state, and timeline events.

## Enrichment

Open **Mock Enrichment**, choose a fixed tool, and enter a test value. Results are local fixtures and are not live threat intelligence.

## Approvals

Open **Approval Gates**. An approver who did not request the action can approve or deny it. Denial skips the protected action only.

## Rollback

Open **Rollback**, select a reversible action, enter a reason, and confirm. Rollback preserves the original execution and action history.
