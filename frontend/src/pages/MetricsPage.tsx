import { useCallback, useEffect, useState } from "react";
import { BarChart3, RefreshCw } from "lucide-react";
import { api, ApiClientError } from "../services/api";
import type { MetricsRecord, PlaybookRecord, User } from "../types";

function MetricCard({ label, value, note }: { label: string; value: string | number; note?: string }) {
  return <div className="card metric-card"><div className="muted">{label}</div><div className="metric-value">{value}</div>{note && <div className="metric-note">{note}</div>}</div>;
}

function rate(value: number | null): string {
  return value === null ? "—" : `${(value * 100).toFixed(1)}%`;
}

export function MetricsPage({ user }: { user: User }) {
  const [metrics, setMetrics] = useState<MetricsRecord | null>(null);
  const [playbooks, setPlaybooks] = useState<PlaybookRecord[]>([]);
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [alertType, setAlertType] = useState("");
  const [playbookId, setPlaybookId] = useState("");
  const [loading, setLoading] = useState(true);
  const [evaluating, setEvaluating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const canEvaluate = user.role === "ADMIN" || user.role === "OPERATOR";

  const loadMetrics = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [data, playbookRows] = await Promise.all([
        api.getMetrics({
          date_from: dateFrom ? new Date(`${dateFrom}T00:00:00`).toISOString() : undefined,
          date_to: dateTo ? new Date(`${dateTo}T23:59:59`).toISOString() : undefined,
          alert_type: alertType || undefined,
          playbook_id: playbookId || undefined,
        }),
        api.listPlaybooks(),
      ]);
      setMetrics(data);
      setPlaybooks(playbookRows);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not load stored performance metrics.");
    } finally {
      setLoading(false);
    }
  }, [alertType, dateFrom, dateTo, playbookId]);

  useEffect(() => { void loadMetrics(); }, [loadMetrics]);

  const runFixtureBenchmark = async () => {
    setEvaluating(true);
    setError(null);
    setNotice(null);
    try {
      const result = await api.evaluateFixtures();
      setMetrics(result);
      setNotice(
        `Fixture benchmark completed and persisted ${result.fixture_benchmark_metrics.sample_count} labeled samples.`
      );
    } catch (err) {
      setError(err instanceof ApiClientError ? `${err.message} (${err.code})` : "Fixture benchmark failed.");
    } finally {
      setEvaluating(false);
    }
  };

  const exportHref = `/api/v1/reports/metrics?format=JSON`;
  const maxAlerts = Math.max(1, ...(metrics?.historical_series.map((point) => point.alerts) ?? [0]));
  const classification = metrics?.live_classification_metrics;
  const execution = metrics?.live_execution_metrics;

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">Performance Metrics</h1>
        <p className="page-desc">Calculated from persisted alerts, decisions, executions, approvals, and rollback records; benchmark results are separated from live operations.</p>
      </div>
      {error && <div className="banner banner-error">{error}</div>}
      {notice && <div className="banner banner-success">{notice}</div>}
      <section className="card metrics-filters">
        <div className="form-field"><label className="form-label" htmlFor="metric-from">From</label><input id="metric-from" type="date" className="input" value={dateFrom} onChange={(e) => setDateFrom(e.target.value)} /></div>
        <div className="form-field"><label className="form-label" htmlFor="metric-to">To</label><input id="metric-to" type="date" className="input" value={dateTo} onChange={(e) => setDateTo(e.target.value)} /></div>
        <div className="form-field"><label className="form-label" htmlFor="metric-alert-type">Alert type</label><input id="metric-alert-type" className="input" value={alertType} placeholder="All types" onChange={(e) => setAlertType(e.target.value)} /></div>
        <div className="form-field"><label className="form-label" htmlFor="metric-playbook">Playbook</label><select id="metric-playbook" className="select" value={playbookId} onChange={(e) => setPlaybookId(e.target.value)}><option value="">All playbooks</option>{playbooks.map((item) => <option key={item.id} value={item.id}>{item.name} v{item.version}</option>)}</select></div>
        <button type="button" className="btn btn-secondary" onClick={() => void loadMetrics()} disabled={loading}><RefreshCw size={14} /> Refresh</button>
      </section>
      {canEvaluate ? (
        <section className="card" style={{ marginTop: 12 }}>
          <h2 className="card-title">Run controlled fixture benchmark</h2>
          <p className="muted">
            Runs the labeled local fixture set through the backend, persists benchmark-tagged decisions, and refreshes the results below. This is separate from the T1-T8 workflow demonstration and does not use external services.
          </p>
          <button type="button" className="btn btn-primary" onClick={() => void runFixtureBenchmark()} disabled={evaluating}>
            {evaluating ? "Evaluating fixtures..." : "Run fixture benchmark"}
          </button>
        </section>
      ) : (
        <div className="banner banner-info">Fixture evaluation is read-only for your role. Running it requires OPERATOR or ADMIN permissions.</div>
      )}
      {loading ? <div className="card">Calculating metrics from persisted records...</div> : metrics && (
        <>
          {metrics.total_alerts === 0 && metrics.historical_series.length === 0 && (
            <div className="banner banner-info">No Computed Metrics Yet — metrics will populate from persisted alerts and execution records; no sample statistics are fabricated.</div>
          )}
          <div className="metric-grid">
            <MetricCard label="Total alerts" value={metrics.total_alerts} />
            <MetricCard label="Open cases" value={metrics.open_cases} />
            <MetricCard label="High / critical alerts" value={metrics.critical_high_alerts} />
            <MetricCard label="Pending approvals" value={metrics.pending_approval_cases} />
            <MetricCard label="Contained cases" value={metrics.contained_cases} />
            <MetricCard label="Failed executions" value={execution?.failed_executions ?? 0} />
          </div>
          <div className="grid-2 metrics-sections">
            <section className="card">
              <h2 className="card-title"><BarChart3 size={16} /> Live classification</h2>
              <p className="muted">Only non-benchmark decisions from stored application activity. Unlabeled alerts are excluded from precision / recall.</p>
              <div className="metric-grid compact">
                <MetricCard label="Detection coverage" value={rate(classification?.detection_coverage ?? null)} />
                <MetricCard label="Precision" value={rate(classification?.precision ?? null)} />
                <MetricCard label="Recall" value={rate(classification?.recall ?? null)} />
                <MetricCard label="F1-score" value={rate(classification?.f1_score ?? null)} />
                <MetricCard label="TP / FP" value={`${classification?.true_positives ?? 0} / ${classification?.false_positives ?? 0}`} />
                <MetricCard label="FN / TN" value={`${classification?.false_negatives ?? 0} / ${classification?.true_negatives ?? 0}`} />
              </div>
              {classification?.undefined_reasons.map((item) => <p className="metric-note" key={item}>{item}</p>)}
            </section>
            <section className="card">
              <h2 className="card-title">Execution health</h2>
              <div className="metric-grid compact">
                <MetricCard label="Successful execution rate" value={rate(execution?.successful_execution_rate ?? null)} />
                <MetricCard label="Failed-step rate" value={rate(execution?.failed_step_rate ?? null)} />
                <MetricCard label="Avg. playbook time" value={execution?.average_playbook_execution_ms === null ? "—" : `${execution?.average_playbook_execution_ms} ms`} />
                <MetricCard label="Avg. decision latency" value={execution?.average_decision_latency_ms === null ? "—" : `${execution?.average_decision_latency_ms} ms`} />
                <MetricCard label="Approval denial rate" value={rate(execution?.approval_denial_rate ?? null)} />
                <MetricCard label="Rollback success rate" value={rate(execution?.rollback_success_rate ?? null)} />
              </div>
              {execution?.undefined_reasons.map((item) => <p className="metric-note" key={item}>{item}</p>)}
            </section>
            <section className="card">
              <h2 className="card-title">Fixture benchmark</h2>
              <p className="muted">Explicitly labeled evaluation data, kept separate from live operational metrics.</p>
              <div className="metric-grid compact">
                <MetricCard label="Labeled samples" value={metrics.fixture_benchmark_metrics.sample_count} />
                <MetricCard label="Precision" value={rate(metrics.fixture_benchmark_metrics.precision)} />
                <MetricCard label="Recall" value={rate(metrics.fixture_benchmark_metrics.recall)} />
                <MetricCard label="F1-score" value={rate(metrics.fixture_benchmark_metrics.f1_score)} />
              </div>
              {metrics.fixture_benchmark_metrics.undefined_reasons.map((item) => <p className="metric-note" key={item}>{item}</p>)}
            </section>
            <section className="card">
              <h2 className="card-title">Historical alerts</h2>
              {metrics.historical_series.length === 0 ? <p className="muted">No stored alert history in the selected range.</p> : (
                <div className="history-bars">
                  {metrics.historical_series.map((point) => (
                    <div className="history-row" key={point.bucket}>
                      <span className="mono">{point.bucket}</span>
                      <div className="history-track"><div className="history-fill" style={{ width: `${Math.max(3, (point.alerts / maxAlerts) * 100)}%` }} /></div>
                      <span>{point.alerts} alerts · {point.completed} completed · {point.failed} failed</span>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>
          <div className="button-row" style={{ marginTop: 16 }}>
            <a className="btn btn-secondary" href={exportHref}>Export metrics JSON</a>
            <span className="muted">Calculated at {new Date(metrics.calculated_at).toLocaleString()}</span>
          </div>
        </>
      )}
    </div>
  );
}
