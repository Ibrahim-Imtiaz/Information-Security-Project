import { useEffect, useState } from "react";
import { ScrollText } from "lucide-react";
import { EmptyState } from "../components/EmptyState";
import { api, ApiClientError } from "../services/api";
import type { AuditEventRecord, User } from "../types";

export function AuditLogsPage({ user }: { user: User }) {
  const [events, setEvents] = useState<AuditEventRecord[]>([]);
  const [loading, setLoading] = useState(user.role === "ADMIN");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (user.role !== "ADMIN") return;
    let active = true;
    async function load() {
      try {
        const rows = await api.listAuditEvents();
        if (active) setEvents(rows);
      } catch (err) {
        if (active) {
          setError(err instanceof ApiClientError ? err.message : "Failed to load audit events.");
        }
      } finally {
        if (active) setLoading(false);
      }
    }
    void load();
    return () => {
      active = false;
    };
  }, [user.role]);

  if (user.role !== "ADMIN") {
    return (
      <div>
        <div className="page-header">
          <h1 className="page-title">Audit Logs</h1>
          <p className="page-desc">Append-only compliance and security event log.</p>
        </div>
        <div className="banner banner-error">
          Access Restricted: Viewing administrative audit trails requires the ADMIN role (enforced server-side).
        </div>
      </div>
    );
  }

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">Audit Logs</h1>
        <p className="page-desc">
          Immutable append-only audit trail with automatic redaction of credentials, tokens, and secrets.
        </p>
      </div>

      {error && <div className="banner banner-error">{error}</div>}

      {loading ? (
        <div className="card">Loading audit trail...</div>
      ) : events.length === 0 ? (
        <EmptyState
          icon={<ScrollText size={28} />}
          title="No audit events recorded"
          description="Authentication, user administration, and alert ingestion events appear here automatically."
        />
      ) : (
        <div className="card">
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Resource</th>
                  <th>Outcome</th>
                  <th>Correlation ID</th>
                </tr>
              </thead>
              <tbody>
                {events.map((ev) => (
                  <tr key={ev.id}>
                    <td className="mono">{new Date(ev.timestamp).toLocaleString()}</td>
                    <td className="mono">{ev.actor}</td>
                    <td className="mono">{ev.action}</td>
                    <td>
                      {ev.resource_type}
                      {ev.resource_id ? ` (${ev.resource_id.slice(0, 8)}…)` : ""}
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          ev.outcome === "SUCCESS"
                            ? "badge-success"
                            : ev.outcome === "DENIED"
                              ? "badge-danger"
                              : "badge-warning"
                        }`}
                      >
                        {ev.outcome}
                      </span>
                    </td>
                    <td className="mono">{ev.correlation_id.slice(0, 12)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
