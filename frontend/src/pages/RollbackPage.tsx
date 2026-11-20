import { FormEvent, useCallback, useEffect, useState } from "react";
import { RotateCcw } from "lucide-react";
import { api, ApiClientError } from "../services/api";
import type { ContainmentActionRecord, User } from "../types";

export function RollbackPage({ user }: { user: User }) {
  const canRollback = user.role === "ADMIN" || user.role === "OPERATOR";
  const [actions, setActions] = useState<ContainmentActionRecord[]>([]);
  const [reasonById, setReasonById] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadActions = useCallback(async () => {
    try {
      setActions(await api.listContainmentActions());
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not load simulated actions.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void loadActions(); }, [loadActions]);

  const rollback = async (event: FormEvent, action: ContainmentActionRecord) => {
    event.preventDefault();
    const reason = reasonById[action.id]?.trim();
    if (!reason || !window.confirm(`Restore the simulated state for ${action.action_type} on ${action.target}?`)) return;
    setBusyId(action.id);
    setError(null);
    setNotice(null);
    try {
      await api.rollbackAction(action.id, reason);
      setNotice(`Rollback recorded for action ${action.id.slice(0, 8)}. Original execution history was preserved.`);
      await loadActions();
    } catch (err) {
      setError(err instanceof ApiClientError ? `${err.message} (${err.code})` : "Rollback failed.");
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">Rollback</h1>
        <p className="page-desc">Apply compensating actions to simulated containment records. Nothing changes on the host OS or an external system.</p>
      </div>
      {!canRollback && <div className="banner banner-info">Read-only rollback history. Initiating compensating actions requires OPERATOR or ADMIN permissions.</div>}
      <div className="banner banner-info">Rollback restores only local simulated fixture state and keeps the original execution record intact.</div>
      {error && <div className="banner banner-error">{error}</div>}
      {notice && <div className="banner banner-success">{notice}</div>}
      {loading ? <div className="card">Loading containment history...</div> : actions.length === 0 ? (
        <div className="card"><h2 className="card-title">No simulated containment actions</h2><p className="muted">Actions appear after an approved playbook step executes.</p></div>
      ) : (
        <div className="card">
          <div className="table-wrap"><table className="data-table">
            <thead><tr><th>Action / target</th><th>Status</th><th>Reversible</th><th>Rollback</th><th>Created</th><th>Compensating action</th></tr></thead>
            <tbody>{actions.map((action) => {
              const eligible = action.reversible && action.status === "EXECUTED" && action.rollback_status === "NOT_ROLLED_BACK";
              return (
                <tr key={action.id}>
                  <td><strong>{action.action_type}</strong><div className="mono muted">{action.target}</div><div className="mono muted">Case {action.case_id.slice(0, 8)}</div></td>
                  <td>{action.status}</td>
                  <td>{action.reversible ? "Yes" : "No"}</td>
                  <td>{action.rollback_status}</td>
                  <td>{new Date(action.created_at).toLocaleString()}</td>
                  <td>
                    {eligible && canRollback ? (
                      <form onSubmit={(event) => void rollback(event, action)} className="rollback-form">
                        <input className="input" aria-label={`Rollback reason ${action.id}`} required minLength={3} value={reasonById[action.id] ?? ""} placeholder="Reason for rollback" onChange={(e) => setReasonById({ ...reasonById, [action.id]: e.target.value })} />
                        <button type="submit" className="btn btn-secondary" disabled={busyId === action.id}><RotateCcw size={14} /> {busyId === action.id ? "Restoring..." : "Confirm rollback"}</button>
                      </form>
                    ) : action.rollback_state ? (
                      <div><span className="badge badge-success">Restored</span><pre className="json-output">{JSON.stringify(action.rollback_state)}</pre></div>
                    ) : <span className="muted">{action.status === "DENIED" ? "Never executed" : "Not reversible"}</span>}
                  </td>
                </tr>
              );
            })}</tbody>
          </table></div>
        </div>
      )}
    </div>
  );
}
