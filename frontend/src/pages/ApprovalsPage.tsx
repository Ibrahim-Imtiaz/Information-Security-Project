import { FormEvent, useCallback, useEffect, useState } from "react";
import { Check, X } from "lucide-react";
import { api, ApiClientError } from "../services/api";
import type { ApprovalRecord, User } from "../types";

export function ApprovalsPage({ user }: { user: User }) {
  const [approvals, setApprovals] = useState<ApprovalRecord[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [reason, setReason] = useState("");
  const [decision, setDecision] = useState<"APPROVED" | "DENIED">("APPROVED");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const canDecide = user.role === "ADMIN" || user.role === "OPERATOR";

  const loadApprovals = useCallback(async () => {
    try {
      setApprovals(await api.listApprovals());
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not load approval history.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadApprovals();
  }, [loadApprovals]);

  const submitDecision = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedId || reason.trim().length < 3) {
      setError("Select a pending request and provide a decision reason (at least 3 characters).");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const result = await api.decideApproval(selectedId, decision, reason.trim());
      setNotice(`Request ${result.status.toLowerCase()}. Its protected action ${result.status === "APPROVED" ? "may now continue" : "was not executed"}.`);
      setReason("");
      setSelectedId("");
      await loadApprovals();
    } catch (err) {
      setError(err instanceof ApiClientError ? `${err.message} (${err.code})` : "Could not record this decision.");
    } finally {
      setBusy(false);
    }
  };

  const pending = approvals.filter((item) => item.status === "PENDING");
  const selected = approvals.find((item) => item.id === selectedId);

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">Approval Gates</h1>
        <p className="page-desc">Review persisted requests for simulated high-impact actions. A denial prevents the linked action from running.</p>
      </div>
      {!canDecide && <div className="banner banner-info">Read-only approval history. Decisions require OPERATOR or ADMIN permissions.</div>}
      {error && <div className="banner banner-error">{error}</div>}
      {notice && <div className="banner banner-success">{notice}</div>}
      {loading ? <div className="card">Loading approval requests...</div> : (
        <div className="grid-2">
          <section className="card">
            <h2 className="card-title">Pending requests ({pending.length})</h2>
            {pending.length === 0 ? <p className="muted">No pending approvals.</p> : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead><tr><th>Action</th><th>Target</th><th>Requester</th><th>Requested</th></tr></thead>
                  <tbody>{pending.map((item) => (
                    <tr key={item.id} className={selectedId === item.id ? "row-selected" : ""} onClick={() => setSelectedId(item.id)}>
                      <td><button type="button" className="table-link" onClick={() => setSelectedId(item.id)}>{item.requested_action}</button></td>
                      <td className="mono">{item.target ?? "—"}</td>
                      <td>{item.requested_by_username ?? item.requested_by_id.slice(0, 8)}</td>
                      <td>{new Date(item.created_at).toLocaleString()}</td>
                    </tr>
                  ))}</tbody>
                </table>
              </div>
            )}
          </section>
          <section className="card">
            <h2 className="card-title">Request details</h2>
            {selected ? (
              <>
                <dl className="detail-list">
                  <dt>Action</dt><dd>{selected.requested_action}</dd>
                  <dt>Target</dt><dd className="mono">{selected.target ?? "—"}</dd>
                  <dt>Case</dt><dd className="mono">{selected.case_id ?? "—"}</dd>
                  <dt>Requested by</dt><dd>{selected.requested_by_username ?? selected.requested_by_id}</dd>
                  <dt>Execution</dt><dd className="mono">{selected.execution_id}</dd>
                  <dt>Status</dt><dd>{selected.status}</dd>
                  <dt>Request context</dt><dd>{selected.reason ?? "No additional context supplied."}</dd>
                </dl>
                {canDecide && selected.status === "PENDING" && (
                  <form className="form-grid" onSubmit={(event) => void submitDecision(event)}>
                    <div className="form-field">
                      <label className="form-label" htmlFor="approval-decision">Decision</label>
                      <select id="approval-decision" className="select" value={decision} onChange={(e) => setDecision(e.target.value as "APPROVED" | "DENIED")}>
                        <option value="APPROVED">Approve</option><option value="DENIED">Deny</option>
                      </select>
                    </div>
                    <div className="form-field full">
                      <label className="form-label" htmlFor="approval-reason">{decision === "DENIED" ? "Reason for denial (required)" : "Decision reason"}</label>
                      <textarea id="approval-reason" className="textarea" rows={3} minLength={3} required value={reason} onChange={(e) => setReason(e.target.value)} />
                    </div>
                    <div className="full button-row">
                      <button type="submit" className={`btn ${decision === "DENIED" ? "btn-danger" : "btn-primary"}`} disabled={busy}>
                        {decision === "DENIED" ? <X size={15} /> : <Check size={15} />}
                        {busy ? "Recording..." : decision === "DENIED" ? "Deny protected action" : "Approve and continue"}
                      </button>
                      <span className="muted">Requesters cannot decide their own requests unless an administrator enables that policy.</span>
                    </div>
                  </form>
                )}
              </>
            ) : <p className="muted">Select a pending request to inspect its evidence and record a decision.</p>}
          </section>
          <section className="card full">
            <h2 className="card-title">Decision history</h2>
            {approvals.filter((item) => item.status !== "PENDING").length === 0 ? <p className="muted">No approval decisions have been recorded.</p> : (
              <div className="table-wrap"><table className="data-table">
                <thead><tr><th>Action</th><th>Target</th><th>Status</th><th>Decided by</th><th>Reason</th><th>Timestamp</th></tr></thead>
                <tbody>{approvals.filter((item) => item.status !== "PENDING").map((item) => (
                  <tr key={item.id}><td>{item.requested_action}</td><td className="mono">{item.target ?? "—"}</td><td>{item.status}</td><td>{item.decided_by_username ?? "—"}</td><td>{item.reason ?? "—"}</td><td>{item.decided_at ? new Date(item.decided_at).toLocaleString() : "—"}</td></tr>
                ))}</tbody>
              </table></div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
