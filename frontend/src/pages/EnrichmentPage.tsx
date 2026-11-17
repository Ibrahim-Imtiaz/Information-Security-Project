import { FormEvent, useCallback, useEffect, useState } from "react";
import { FileSearch } from "lucide-react";
import { api, ApiClientError } from "../services/api";
import type { CaseRecord, EnrichmentRecord, User } from "../types";

type ToolName = "ip_reputation" | "domain_reputation" | "malware_hash" | "related_event_correlation";

const TOOL_OPTIONS: Array<{ value: ToolName; label: string; placeholder: string }> = [
  { value: "ip_reputation", label: "IP reputation (simulated)", placeholder: "198.51.100.44" },
  { value: "domain_reputation", label: "Domain reputation (simulated)", placeholder: "evil-auth.example" },
  { value: "malware_hash", label: "Malware hash (simulated)", placeholder: "SHA-256 test hash" },
  { value: "related_event_correlation", label: "Related event correlation (local)", placeholder: "IOC, username, or alert type" },
];

export function EnrichmentPage({ user }: { user: User }) {
  const canRun = user.role === "ADMIN" || user.role === "OPERATOR";
  const [cases, setCases] = useState<CaseRecord[]>([]);
  const [caseId, setCaseId] = useState("");
  const [tool, setTool] = useState<ToolName>("ip_reputation");
  const [indicator, setIndicator] = useState("");
  const [history, setHistory] = useState<EnrichmentRecord[]>([]);
  const [result, setResult] = useState<EnrichmentRecord | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadCases = useCallback(async () => {
    try {
      const rows = await api.listCases();
      setCases(rows);
      if (!caseId && rows[0]) setCaseId(rows[0].id);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not load cases.");
    }
  }, [caseId]);

  const loadHistory = useCallback(async () => {
    if (!caseId) {
      setHistory([]);
      return;
    }
    try {
      setHistory(await api.listCaseEnrichments(caseId));
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not load enrichment history.");
    }
  }, [caseId]);

  useEffect(() => { void loadCases(); }, [loadCases]);
  useEffect(() => { void loadHistory(); }, [loadHistory]);

  const submitLookup = async (event: FormEvent) => {
    event.preventDefault();
    if (!caseId || !indicator.trim()) {
      setError("Select a case and provide an indicator.");
      return;
    }
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const record = await api.runEnrichment({ case_id: caseId, tool_name: tool, indicator_value: indicator.trim() });
      setResult(record);
      await loadHistory();
    } catch (err) {
      setError(err instanceof ApiClientError ? `${err.message} (${err.code})` : "Mock lookup failed.");
    } finally {
      setBusy(false);
    }
  };

  const selectedTool = TOOL_OPTIONS.find((item) => item.value === tool) ?? TOOL_OPTIONS[0];
  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">Mock Enrichment</h1>
        <p className="page-desc">Run deterministic local fixture lookups; results are explicitly simulated and never sourced from external reputation services.</p>
      </div>
      {!canRun && <div className="banner banner-info">Read-only enrichment history. Running mock tools requires OPERATOR or ADMIN permissions.</div>}
      <div className="banner banner-info">SIMULATED LOCAL DATA ONLY · No VirusTotal, AbuseIPDB, or external network lookups are performed.</div>
      {error && <div className="banner banner-error">{error}</div>}
      <div className="grid-2">
        <form className="card form-grid" onSubmit={(event) => void submitLookup(event)}>
          <div className="card-title full"><FileSearch size={16} color="var(--accent-hover)" /> Run a mock tool</div>
          <div className="form-field full">
            <label className="form-label" htmlFor="enrichment-case">Case</label>
            <select id="enrichment-case" className="select" disabled={!canRun} value={caseId} onChange={(e) => setCaseId(e.target.value)}>
              <option value="">Choose a case</option>
              {cases.map((item) => <option key={item.id} value={item.id}>{item.alert?.external_event_id ?? item.id} · {item.alert?.alert_type ?? "case"}</option>)}
            </select>
          </div>
          <div className="form-field full">
            <label className="form-label" htmlFor="enrichment-tool">Tool</label>
            <select id="enrichment-tool" className="select" disabled={!canRun} value={tool} onChange={(e) => setTool(e.target.value as ToolName)}>
              {TOOL_OPTIONS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
            </select>
          </div>
          <div className="form-field full">
            <label className="form-label" htmlFor="enrichment-indicator">Indicator</label>
            <input id="enrichment-indicator" className="input mono" disabled={!canRun} required maxLength={512} value={indicator} placeholder={selectedTool.placeholder} onChange={(e) => setIndicator(e.target.value)} />
          </div>
          <div className="full"><button type="submit" className="btn btn-primary" disabled={!canRun || busy || !caseId}>{busy ? "Looking up..." : "Run simulated lookup"}</button></div>
          {result && (
            <div className="full result-panel">
              <div className="card-title">{String(result.result.result)} <span className="badge badge-info">Simulated</span></div>
              <p>{String(result.result.explanation)}</p>
              <dl className="detail-list">
                <dt>Tool</dt><dd>{result.tool_name}</dd>
                <dt>Query</dt><dd className="mono">{String(result.result.query_indicator)}</dd>
                <dt>Confidence</dt><dd>{result.result.confidence === undefined ? "—" : `${Math.round(Number(result.result.confidence) * 100)}%`}</dd>
                <dt>Evidence</dt><dd><pre className="json-output">{JSON.stringify(result.evidence, null, 2)}</pre></dd>
              </dl>
            </div>
          )}
        </form>
        <section className="card">
          <h2 className="card-title">Persisted case lookup history</h2>
          {history.length === 0 ? <p className="muted">No enrichment results have been recorded for this case.</p> : (
            <div className="table-wrap"><table className="data-table">
              <thead><tr><th>When</th><th>Tool</th><th>Indicator</th><th>Result</th></tr></thead>
              <tbody>{history.map((item) => (
                <tr key={item.id}><td>{new Date(item.created_at).toLocaleString()}</td><td>{item.tool_name}</td><td className="mono">{String(item.result.query_indicator ?? "—")}</td><td>{String(item.result.result ?? "—")}</td></tr>
              ))}</tbody>
            </table></div>
          )}
        </section>
      </div>
    </div>
  );
}
