import { useEffect, useState } from "react";
import { Activity, AlertTriangle, CheckSquare, Database, Play, ShieldCheck } from "lucide-react";
import { api, ApiClientError } from "../services/api";
import type { ApprovalRecord, CaseRecord, HealthStatus, MetricsRecord, NavSectionId, User } from "../types";

interface OverviewPageProps {
  user: User;
  health: HealthStatus | null;
  onNavigate: (section: NavSectionId) => void;
}

export function OverviewPage({ user, health, onNavigate }: OverviewPageProps) {
  const [metrics, setMetrics] = useState<MetricsRecord | null>(null);
  const [cases, setCases] = useState<CaseRecord[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRecord[]>([]);
  const [recentDecisions, setRecentDecisions] = useState<Array<{ caseId: string; classification: string; explanation: string }>>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const [metricData, caseRows, approvalRows] = await Promise.all([
          api.getMetrics(),
          api.listCases(),
          api.listApprovals(),
        ]);
        const latestCases = caseRows.slice(0, 5);
        const details = await Promise.all(latestCases.map((item) => api.getCase(item.id)));
        if (!active) return;
        setMetrics(metricData);
        setCases(caseRows);
        setApprovals(approvalRows);
        setRecentDecisions(
          details.flatMap((item) =>
            item.decisions.map((decision) => ({
              caseId: item.id,
              classification: String(decision.classification ?? "ANALYZED"),
              explanation: String(decision.reasoning ?? ""),
            }))
          ).slice(0, 5)
        );
      } catch (err) {
        if (active) setError(err instanceof ApiClientError ? err.message : "Failed to load overview data.");
      } finally {
        if (active) setLoading(false);
      }
    }
    void load();
    return () => { active = false; };
  }, []);

  const pendingApprovals = approvals.filter((item) => item.status === "PENDING").length;
  const failedExecutions = metrics?.live_execution_metrics.failed_executions ?? 0;
  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">SOC Overview</h1>
        <p className="page-desc">Live operational status and persisted security workflow activity. No placeholder statistics are shown.</p>
      </div>
      {error && <div className="banner banner-error">{error}</div>}
      <div className="metric-grid overview-metrics">
        <div className="card metric-card"><div className="card-title"><Database size={16} color="var(--success)" />Backend & database</div><div className="metric-value">{health ? health.status.toUpperCase() : "Checking..."}</div><div className="metric-note">DB: {health?.database ?? "pending"} · {health?.version ?? "—"}</div></div>
        <div className="card metric-card"><div className="card-title"><Activity size={16} color="var(--accent-hover)" />Total alerts</div><div className="metric-value">{loading ? "—" : metrics?.total_alerts ?? 0}</div><div className="metric-note">Validated and stored in SQLite</div></div>
        <div className="card metric-card"><div className="card-title"><ShieldCheck size={16} color="var(--accent-hover)" />Open cases</div><div className="metric-value">{loading ? "—" : metrics?.open_cases ?? 0}</div><div className="metric-note">Open or under investigation</div></div>
        <div className="card metric-card"><div className="card-title"><AlertTriangle size={16} color="var(--warning)" />High / critical</div><div className="metric-value">{loading ? "—" : metrics?.critical_high_alerts ?? 0}</div><div className="metric-note">Stored alert severity</div></div>
        <div className="card metric-card"><div className="card-title"><Play size={16} color="var(--accent-hover)" />Active executions</div><div className="metric-value">{loading ? "—" : metrics?.live_execution_metrics.active_executions ?? 0}</div><div className="metric-note">Pending, running, or waiting approval</div></div>
        <div className="card metric-card"><div className="card-title"><CheckSquare size={16} color="var(--warning)" />Pending approvals</div><div className="metric-value">{loading ? "—" : pendingApprovals}</div><div className="metric-note">Persisted human approval requests</div></div>
        <div className="card metric-card"><div className="card-title"><AlertTriangle size={16} color="var(--danger)" />Failed executions</div><div className="metric-value">{loading ? "—" : failedExecutions}</div><div className="metric-note">Live records only; benchmarks excluded</div></div>
      </div>
      <div className="grid-2" style={{ marginTop: 16 }}>
        <section className="card">
          <h2 className="card-title">Recent activity</h2>
          {cases.slice(0, 5).length === 0 ? <p className="muted">No case activity has been persisted yet.</p> : (
            <div className="recent-list">{cases.slice(0, 5).map((item) => (
              <button type="button" className="recent-item" key={item.id} onClick={() => onNavigate("cases")}>
                <span className="badge badge-info">{item.case_status}</span>
                <strong>{item.alert?.external_event_id ?? item.id.slice(0, 8)}</strong>
                <span>{item.alert?.alert_type} · {new Date(item.updated_at).toLocaleString()}</span>
              </button>
            ))}</div>
          )}
          <button type="button" className="btn btn-secondary" style={{ marginTop: 12 }} onClick={() => onNavigate("cases")}>Open case timeline</button>
        </section>
        <section className="card">
          <h2 className="card-title">Recent security decisions</h2>
          {recentDecisions.length === 0 ? <p className="muted">No security decisions have been recorded.</p> : (
            <div className="recent-list">{recentDecisions.map((item, index) => (
              <div className="recent-item decision-item" key={`${item.caseId}-${index}`}>
                <span className="badge badge-warning">{item.classification}</span>
                <span>{item.explanation || "Decision persisted by the security engine."}</span>
              </div>
            ))}</div>
          )}
        </section>
      </div>
      <section className="card overview-footer">
        <h2 className="card-title">Current session & controls</h2>
        <div className="overview-session"><span>Principal: <strong>{user.username}</strong></span><span>Role: <strong>{user.role}</strong></span><span>Mode: <strong>Local controlled simulation</strong></span></div>
        <div className="button-row" style={{ marginTop: 14 }}>
          <button type="button" className="btn btn-primary" onClick={() => onNavigate("alerts")}>Submit alert</button>
          <button type="button" className="btn btn-secondary" onClick={() => onNavigate("playbooks")}>Design playbook</button>
          <button type="button" className="btn btn-secondary" onClick={() => onNavigate("metrics")}>View metrics</button>
        </div>
      </section>
    </div>
  );
}
