import { FormEvent, useCallback, useEffect, useState } from "react";
import { Send, Webhook } from "lucide-react";
import { SeverityBadge } from "../components/SeverityBadge";
import { api, ApiClientError } from "../services/api";
import type {
  AlertRecord,
  AlertSeverity,
  AlertSubmitPayload,
  AlertSubmitResponse,
  SecurityFixture,
  User,
} from "../types";

interface AlertWebhookPageProps {
  user: User;
}

const DEFAULT_FORM: AlertSubmitPayload = {
  external_event_id: "",
  source: "siem-sim",
  alert_type: "suspicious_login",
  severity: "MEDIUM",
  title: "",
  description: "",
  indicators: {
    source_ip: "",
    username: "",
    hostname: "",
  },
  raw_tags: ["manual-test"],
  auto_execute: true,
};

export function AlertWebhookPage({ user }: AlertWebhookPageProps) {
  const canSubmit = user.role === "ADMIN" || user.role === "OPERATOR";
  const [fixtures, setFixtures] = useState<SecurityFixture[]>([]);
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [form, setForm] = useState<AlertSubmitPayload>(DEFAULT_FORM);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AlertSubmitResponse | null>(null);

  const loadData = useCallback(async () => {
    try {
      const alertRows = await api.listAlerts();
      setAlerts(alertRows);
      if (canSubmit) {
        const fixtureRows = await api.listFixtures();
        setFixtures(fixtureRows);
      }
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load alerts.");
    }
  }, [canSubmit]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const applyFixture = (fixtureId: string) => {
    const match = fixtures.find((f) => f.fixture_id === fixtureId);
    if (!match) return;
    setForm({
      ...match.payload,
      indicators: { ...match.payload.indicators },
      raw_tags: [...match.payload.raw_tags],
      auto_execute: true,
    });
    setResult(null);
    setError(null);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setResult(null);
    setSubmitting(true);

    try {
      const cleanedIndicators = Object.fromEntries(
        Object.entries(form.indicators).filter(([, val]) => val !== "" && val !== undefined)
      );
      const response = await api.submitAlert({
        ...form,
        indicators: cleanedIndicators,
      });
      setResult(response);
      await loadData();
    } catch (err) {
      if (err instanceof ApiClientError) {
        const detailMsg = err.details.map((d) => `${d.field ?? "field"}: ${d.message}`).join("; ");
        setError(detailMsg ? `${err.message} — ${detailMsg}` : `${err.message} (${err.code})`);
      } else {
        setError("Failed to submit alert.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">Alert Webhook</h1>
        <p className="page-desc">
          Submit simulated security alerts for server-side validation, idempotency verification, initial case creation, and audit logging.
        </p>
      </div>

      {!canSubmit && (
        <div className="banner banner-info">
          Your role (<span className="mono">{user.role}</span>) has read-only access. Alert submission requires OPERATOR or ADMIN privileges.
        </div>
      )}

      {error && <div className="banner banner-error">{error}</div>}
      {result && (
        <div className="banner banner-success">
          <strong>{result.idempotent_replay ? "Idempotent Replay:" : "Alert Ingested:"}</strong>{" "}
          {result.message} Case ID: <span className="mono">{result.case.id}</span>
        </div>
      )}

      <div className="grid-2" style={{ alignItems: "start" }}>
        <div className="card">
          <div className="card-title">
            <Webhook size={16} color="var(--accent-hover)" />
            <span>Submit Sample Alert</span>
          </div>

          {canSubmit && fixtures.length > 0 && (
            <div className="form-field" style={{ marginBottom: 14 }}>
              <label className="form-label" htmlFor="fixture-select">
                Load Safe Test Fixture
              </label>
              <select
                id="fixture-select"
                className="select"
                defaultValue=""
                onChange={(e) => applyFixture(e.target.value)}
              >
                <option value="" disabled>
                  Select a controlled scenario fixture...
                </option>
                {fixtures.map((fx) => (
                  <option key={fx.fixture_id} value={fx.fixture_id}>
                    {fx.label}
                  </option>
                ))}
              </select>
            </div>
          )}

          <form onSubmit={(e) => void handleSubmit(e)} className="form-grid">
            <div className="form-field">
              <label className="form-label" htmlFor="alert-event-id">
                External Event ID
              </label>
              <input
                id="alert-event-id"
                className="input mono"
                required
                disabled={!canSubmit}
                value={form.external_event_id}
                onChange={(e) => setForm({ ...form, external_event_id: e.target.value })}
                placeholder="evt-sim-0001"
              />
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="alert-severity">
                Severity
              </label>
              <select
                id="alert-severity"
                className="select"
                disabled={!canSubmit}
                value={form.severity}
                onChange={(e) => setForm({ ...form, severity: e.target.value as AlertSeverity })}
              >
                <option value="LOW">LOW</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="HIGH">HIGH</option>
                <option value="CRITICAL">CRITICAL</option>
              </select>
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="alert-source">
                Source
              </label>
              <input
                id="alert-source"
                className="input"
                required
                disabled={!canSubmit}
                value={form.source}
                onChange={(e) => setForm({ ...form, source: e.target.value })}
              />
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="alert-type">
                Alert Type
              </label>
              <input
                id="alert-type"
                className="input"
                required
                disabled={!canSubmit}
                value={form.alert_type}
                onChange={(e) => setForm({ ...form, alert_type: e.target.value })}
              />
            </div>

            <div className="form-field full">
              <label className="form-label" htmlFor="alert-title">
                Title
              </label>
              <input
                id="alert-title"
                className="input"
                required
                disabled={!canSubmit}
                value={form.title}
                onChange={(e) => setForm({ ...form, title: e.target.value })}
                placeholder="Short incident summary"
              />
            </div>

            <div className="form-field full">
              <label className="form-label" htmlFor="alert-description">
                Description
              </label>
              <textarea
                id="alert-description"
                className="textarea"
                rows={3}
                required
                disabled={!canSubmit}
                value={form.description}
                onChange={(e) => setForm({ ...form, description: e.target.value })}
                placeholder="Observed event details"
              />
            </div>

            <div className="form-field full">
              <label className="inline-check" htmlFor="alert-auto-execute">
                <input
                  id="alert-auto-execute"
                  type="checkbox"
                  disabled={!canSubmit}
                  checked={form.auto_execute ?? false}
                  onChange={(e) => setForm({ ...form, auto_execute: e.target.checked })}
                />
                Run the matching enabled playbook after ingestion
              </label>
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="alert-source-ip">
                Source IP (optional)
              </label>
              <input
                id="alert-source-ip"
                className="input mono"
                disabled={!canSubmit}
                value={form.indicators.source_ip ?? ""}
                onChange={(e) =>
                  setForm({
                    ...form,
                    indicators: { ...form.indicators, source_ip: e.target.value },
                  })
                }
                placeholder="198.51.100.44"
              />
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="alert-username">
                Target Username (optional)
              </label>
              <input
                id="alert-username"
                className="input"
                disabled={!canSubmit}
                value={form.indicators.username ?? ""}
                onChange={(e) =>
                  setForm({
                    ...form,
                    indicators: { ...form.indicators, username: e.target.value },
                  })
                }
                placeholder="alice.analyst"
              />
            </div>

            <div className="form-field full">
              <button
                type="submit"
                className="btn btn-primary"
                disabled={!canSubmit || submitting}
              >
                <Send size={15} />
                <span>{submitting ? "Submitting..." : "Submit Alert to Pipeline"}</span>
              </button>
            </div>
          </form>
        </div>

        <div className="card">
          <div className="card-title">Recent Validated Alerts</div>
          {alerts.length === 0 ? (
            <p style={{ color: "var(--text-secondary)", margin: 0 }}>
              No alerts submitted yet. Use the form to ingest a simulated alert.
            </p>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Event ID</th>
                    <th>Type</th>
                    <th>Severity</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {alerts.map((a) => (
                    <tr key={a.id}>
                      <td className="mono">{a.external_event_id}</td>
                      <td>{a.alert_type}</td>
                      <td>
                        <SeverityBadge severity={a.severity} />
                      </td>
                      <td>
                        <span className="badge badge-info">{a.processing_status}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
