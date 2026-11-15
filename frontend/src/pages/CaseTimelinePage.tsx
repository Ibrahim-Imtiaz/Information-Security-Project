import { useCallback, useEffect, useState } from "react";
import { Activity, FileDown, Play, Search, ShieldCheck } from "lucide-react";
import { EmptyState } from "../components/EmptyState";
import { SeverityBadge } from "../components/SeverityBadge";
import { api, ApiClientError } from "../services/api";
import type { CaseRecord, PlaybookRecord, TimelineRecord, User } from "../types";

type CaseDetails = Awaited<ReturnType<typeof api.getCase>>;

export function CaseTimelinePage({ user }: { user: User }) {
  const [cases, setCases] = useState<CaseRecord[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [detail, setDetail] = useState<CaseDetails | null>(null);
  const [playbooks, setPlaybooks] = useState<PlaybookRecord[]>([]);
  const [playbookId, setPlaybookId] = useState("");
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const canAct = user.role === "ADMIN" || user.role === "OPERATOR";

  const loadCases = useCallback(async () => {
    try {
      const rows = await api.listCases({
        search: search || undefined,
        severity: severity || undefined,
        status: status || undefined,
        date_from: dateFrom ? new Date(`${dateFrom}T00:00:00`).toISOString() : undefined,
        date_to: dateTo ? new Date(`${dateTo}T23:59:59.999`).toISOString() : undefined,
      });
      setCases(rows);
      if (selectedId && !rows.some((item) => item.id === selectedId)) {
        setSelectedId("");
        setDetail(null);
      } else if (!selectedId && rows[0]) {
        setSelectedId(rows[0].id);
      }
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not load cases.");
    } finally {
      setLoading(false);
    }
  }, [dateFrom, dateTo, search, selectedId, severity, status]);

  const loadPlaybooks = useCallback(async () => {
    try {
      setPlaybooks((await api.listPlaybooks()).filter((item) => item.enabled));
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not load playbooks.");
    }
  }, []);

  const loadDetail = useCallback(async () => {
    if (!selectedId) return;
    try {
      setDetail(await api.getCase(selectedId));
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not load case details.");
    }
  }, [selectedId]);

  useEffect(() => { void loadCases(); }, [loadCases]);
  useEffect(() => { void loadPlaybooks(); }, [loadPlaybooks]);
  useEffect(() => { void loadDetail(); }, [loadDetail]);

  const runAnalysis = async () => {
    if (!selectedId) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const decision = await api.analyzeCase(selectedId);
      setNotice(`Analysis completed: ${String(decision.classification)} — ${String(decision.reasoning)}`);
      await Promise.all([loadCases(), loadDetail()]);
    } catch (err) {
      setError(err instanceof ApiClientError ? `${err.message} (${err.code})` : "Analysis failed.");
    } finally {
      setBusy(false);
    }
  };

  const executePlaybook = async () => {
    if (!selectedId) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const result = await api.executeCase(selectedId, playbookId || undefined);
      setNotice(`Execution ${result.id.slice(0, 8)} is ${result.execution_status}. See the persisted timeline for each step.`);
      await Promise.all([loadCases(), loadDetail()]);
    } catch (err) {
      setError(err instanceof ApiClientError ? `${err.message} (${err.code})` : "Playbook execution failed.");
    } finally {
      setBusy(false);
    }
  };

  const timeline = detail?.timeline_events ?? [];
  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">Case Timeline</h1>
        <p className="page-desc">Search persisted investigations, inspect decisions and evidence, execute versioned playbooks, and export case reports.</p>
      </div>
      {error && <div className="banner banner-error">{error}</div>}
      {notice && <div className="banner banner-success">{notice}</div>}
      <div className="case-filters card">
        <div className="form-field"><label className="form-label" htmlFor="case-search">Search cases</label><div className="search-field"><Search size={15} /><input id="case-search" className="input" value={search} placeholder="Case ID, event ID, decision..." onChange={(e) => setSearch(e.target.value)} /></div></div>
        <div className="form-field"><label className="form-label" htmlFor="case-severity">Severity</label><select id="case-severity" className="select" value={severity} onChange={(e) => setSeverity(e.target.value)}><option value="">All severities</option>{["LOW", "MEDIUM", "HIGH", "CRITICAL"].map((item) => <option key={item}>{item}</option>)}</select></div>
        <div className="form-field"><label className="form-label" htmlFor="case-status">Status</label><select id="case-status" className="select" value={status} onChange={(e) => setStatus(e.target.value)}><option value="">All statuses</option>{["OPEN", "INVESTIGATING", "PENDING_APPROVAL", "CONTAINED", "CLOSED", "FALSE_POSITIVE"].map((item) => <option key={item}>{item}</option>)}</select></div>
        <div className="form-field"><label className="form-label" htmlFor="case-date-from">From</label><input id="case-date-from" className="input" type="date" value={dateFrom} onChange={(e) => setDateFrom(e.target.value)} /></div>
        <div className="form-field"><label className="form-label" htmlFor="case-date-to">To</label><input id="case-date-to" className="input" type="date" value={dateTo} onChange={(e) => setDateTo(e.target.value)} /></div>
      </div>
      {loading ? <div className="card">Loading cases...</div> : cases.length === 0 ? (
        <EmptyState icon={<Activity size={28} />} title="No cases match these filters" badge="Persisted cases only" description="Submit a simulated alert or clear the current filters to see available cases." />
      ) : (
        <div className="case-layout">
          <section className="card case-list">
            <h2 className="card-title">Cases ({cases.length})</h2>
            {cases.map((item) => (
              <button type="button" className={`case-item ${selectedId === item.id ? "selected" : ""}`} key={item.id} onClick={() => setSelectedId(item.id)}>
                <div className="case-item-top"><SeverityBadge severity={item.risk_severity} /><span className="badge badge-info">{item.case_status}</span></div>
                <strong>{String(item.alert?.normalized_payload.title ?? item.alert?.external_event_id ?? item.id)}</strong>
                <span className="mono muted">{item.alert?.external_event_id ?? item.id}</span>
                <span className="muted">{item.alert?.alert_type} · {new Date(item.created_at).toLocaleString()}</span>
              </button>
            ))}
          </section>
          <section className="case-detail">
            {detail ? (
              <>
                <div className="card">
                  <div className="case-detail-heading">
                    <div><h2 className="card-title">Case {detail.id.slice(0, 8)}</h2><p className="muted">{String(detail.alert?.normalized_payload.title ?? detail.alert?.external_event_id)}</p></div>
                    <div className="button-row">
                      {canAct && <a className="btn btn-secondary" href={`/api/v1/reports/cases/${detail.id}?format=JSON`}><FileDown size={14} /> Export JSON</a>}
                      {canAct && <a className="btn btn-secondary" href={`/api/v1/reports/cases/${detail.id}?format=CSV`}>Export CSV</a>}
                    </div>
                  </div>
                  <div className="case-summary">
                    <div><span className="muted">Severity</span><SeverityBadge severity={detail.risk_severity} /></div>
                    <div><span className="muted">Status</span><strong>{detail.case_status}</strong></div>
                    <div><span className="muted">Decision</span><strong>{detail.decision ?? "Pending"}</strong></div>
                    <div><span className="muted">Source</span><strong>{detail.alert?.source ?? "—"}</strong></div>
                  </div>
                  {detail.explanation && <p className="case-explanation">{detail.explanation}</p>}
                  {canAct && (
                    <div className="case-actions">
                      <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => void runAnalysis()}><ShieldCheck size={14} /> Analyze</button>
                      <select className="select" aria-label="Playbook to execute" value={playbookId} onChange={(e) => setPlaybookId(e.target.value)}><option value="">Select matching playbook</option>{playbooks.map((item) => <option value={item.id} key={item.id}>{item.name} v{item.version}</option>)}</select>
                      <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void executePlaybook()}><Play size={14} /> Execute</button>
                    </div>
                  )}
                </div>
                <div className="card">
                  <h3 className="card-title">Investigation timeline ({timeline.length})</h3>
                  {timeline.length === 0 ? <p className="muted">No timeline events have been persisted yet.</p> : (
                    <ol className="timeline-list">
                      {[...timeline].sort((a: TimelineRecord, b: TimelineRecord) => a.created_at.localeCompare(b.created_at)).map((event) => (
                        <li key={event.id} className="timeline-entry">
                          <div className="timeline-dot" />
                          <div className="timeline-entry-head"><strong>{event.event_name.replace(/_/g, " ")}</strong><span className="badge badge-info">{event.status}</span><time>{new Date(event.created_at).toLocaleString()}</time></div>
                          <p>{event.explanation}</p>
                          <div className="muted">Actor: {event.actor} · Correlation: <span className="mono">{event.correlation_id.slice(0, 12)}</span></div>
                          {Object.keys(event.evidence).length > 0 && <details><summary>Evidence</summary><pre className="json-output">{JSON.stringify(event.evidence, null, 2)}</pre></details>}
                        </li>
                      ))}
                    </ol>
                  )}
                </div>
                {detail.executions.length > 0 && <div className="card">
                  <h3 className="card-title">Execution history</h3>
                  {detail.executions.map((execution) => (
                    <div className="execution-card" key={execution.id}>
                      <div><strong>{execution.execution_status}</strong> · Playbook {execution.playbook_id.slice(0, 8)} v{execution.playbook_version} · {execution.duration_ms ?? "—"} ms</div>
                      <div className="table-wrap"><table className="data-table"><thead><tr><th>Step</th><th>Action</th><th>Status</th><th>Explanation</th></tr></thead><tbody>{execution.steps.map((step) => <tr key={step.id}><td>{step.step_order}. {step.step_name}</td><td className="mono">{step.step_type}</td><td>{step.status}</td><td>{step.explanation ?? "—"}</td></tr>)}</tbody></table></div>
                    </div>
                  ))}
                </div>}
              </>
            ) : <div className="card">Select a case to inspect its evidence and history.</div>}
          </section>
        </div>
      )}
    </div>
  );
}
