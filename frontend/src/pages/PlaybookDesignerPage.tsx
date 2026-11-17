import { FormEvent, useCallback, useEffect, useState } from "react";
import { ArrowDown, ArrowUp, Play, Plus, Save, Trash2 } from "lucide-react";
import { api, ApiClientError } from "../services/api";
import type {
  AlertSeverity,
  CaseRecord,
  PlaybookConfiguration,
  PlaybookRecord,
  PlaybookStepConfig,
  SupportedAction,
  User,
} from "../types";

const EMPTY_CONFIG: PlaybookConfiguration = {
  trigger_alert_types: [],
  min_severity: "LOW",
  max_retries: 1,
  steps: [],
};

const STEP_DEFAULT: Omit<PlaybookStepConfig, "name" | "step_type"> = {
  enabled: true,
  parameters: {},
  requires_approval: false,
  failure_behavior: "ABORT",
  max_retries: 1,
};

export function PlaybookDesignerPage({ user }: { user: User }) {
  const canEdit = user.role === "ADMIN";
  const canExecute = canEdit || user.role === "OPERATOR";
  const [playbooks, setPlaybooks] = useState<PlaybookRecord[]>([]);
  const [actions, setActions] = useState<SupportedAction[]>([]);
  const [cases, setCases] = useState<CaseRecord[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [configuration, setConfiguration] = useState<PlaybookConfiguration>(EMPTY_CONFIG);
  const [triggerText, setTriggerText] = useState("");
  const [parameterTexts, setParameterTexts] = useState<string[]>([]);
  const [newStepType, setNewStepType] = useState("");
  const [caseId, setCaseId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    try {
      const [playbookRows, actionRows, caseRows] = await Promise.all([
        api.listPlaybooks(),
        api.listSupportedActions(),
        api.listCases(),
      ]);
      setPlaybooks(playbookRows);
      setActions(actionRows);
      setCases(caseRows);
      if (!newStepType && actionRows[0]) setNewStepType(actionRows[0].step_type);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not load playbooks and cases.");
    }
  }, [newStepType]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const resetForm = () => {
    setSelectedId("");
    setName("");
    setDescription("");
    setEnabled(true);
    setConfiguration(EMPTY_CONFIG);
    setTriggerText("");
    setParameterTexts([]);
    setNotice(null);
  };

  const selectPlaybook = (id: string) => {
    const item = playbooks.find((playbook) => playbook.id === id);
    if (!item) {
      resetForm();
      return;
    }
    setSelectedId(item.id);
    setName(item.name);
    setDescription(item.description);
    setEnabled(item.enabled);
    setConfiguration(item.configuration);
    setTriggerText(item.configuration.trigger_alert_types.join(", "));
    setParameterTexts(item.configuration.steps.map((step) => JSON.stringify(step.parameters, null, 2)));
    setError(null);
    setNotice(null);
  };

  const loadSavedPlaybook = (item: PlaybookRecord) => {
    setSelectedId(item.id);
    setName(item.name);
    setDescription(item.description);
    setEnabled(item.enabled);
    setConfiguration(item.configuration);
    setTriggerText(item.configuration.trigger_alert_types.join(", "));
    setParameterTexts(item.configuration.steps.map((step) => JSON.stringify(step.parameters, null, 2)));
  };

  const updateStep = (index: number, patch: Partial<PlaybookStepConfig>) => {
    setConfiguration((current) => ({
      ...current,
      steps: current.steps.map((step, stepIndex) =>
        stepIndex === index ? { ...step, ...patch } : step
      ),
    }));
  };

  const addStep = () => {
    const action = actions.find((item) => item.step_type === newStepType);
    if (!action) return;
    setConfiguration((current) => ({
      ...current,
      steps: [
        ...current.steps,
        {
          ...STEP_DEFAULT,
          name: action.label,
          step_type: action.step_type,
          requires_approval: action.high_impact,
        },
      ],
    }));
    setParameterTexts((current) => [...current, "{}"]);
  };

  const moveStep = (index: number, direction: -1 | 1) => {
    const target = index + direction;
    if (target < 0 || target >= configuration.steps.length) return;
    setConfiguration((current) => {
      const steps = [...current.steps];
      [steps[index], steps[target]] = [steps[target], steps[index]];
      return { ...current, steps };
    });
    setParameterTexts((current) => {
      const values = [...current];
      [values[index], values[target]] = [values[target], values[index]];
      return values;
    });
  };

  const savePlaybook = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const steps = configuration.steps.map((step, index) => ({
        ...step,
        parameters: JSON.parse(parameterTexts[index] || "{}") as Record<string, unknown>,
      }));
      const draft: PlaybookConfiguration = {
        ...configuration,
        trigger_alert_types: triggerText
          .split(",")
          .map((item) => item.trim().toLowerCase())
          .filter(Boolean),
        steps,
      };
      const validation = await api.validatePlaybook(draft);
      if (!validation.valid) {
        setError(validation.errors.join(" "));
        return;
      }
      if (!name.trim() || !description.trim()) {
        setError("Enter a name and description before saving.");
        return;
      }
      const saved = selectedId
        ? await api.updatePlaybook(selectedId, { description, enabled, configuration: draft })
        : await api.createPlaybook({ name, description, enabled, configuration: draft });
      setNotice(`Saved ${saved.name} v${saved.version}. Previous execution versions remain unchanged.`);
      await loadData();
      loadSavedPlaybook(saved);
    } catch (err) {
      setError(err instanceof SyntaxError
        ? "Step parameters must be valid JSON objects."
        : err instanceof ApiClientError
          ? err.message
          : "Could not save this playbook.");
    } finally {
      setBusy(false);
    }
  };

  const toggleEnabled = async () => {
    if (!selectedId) return;
    setBusy(true);
    setError(null);
    try {
      const updated = await api.togglePlaybook(selectedId, !enabled);
      setEnabled(updated.enabled);
      setNotice(`${updated.name} v${updated.version} is now ${updated.enabled ? "enabled" : "disabled"}.`);
      await loadData();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not update playbook status.");
    } finally {
      setBusy(false);
    }
  };

  const execute = async () => {
    if (!selectedId || !caseId) {
      setError("Select a saved playbook and a case to execute.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const execution = await api.executeCase(caseId, selectedId);
      setNotice(`Execution ${execution.id.slice(0, 8)} is ${execution.execution_status}. Approval gates pause protected actions.`);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not execute the playbook.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">Playbook Designer</h1>
        <p className="page-desc">Compose versioned workflows from the server allowlist. Containment only changes local simulated state.</p>
      </div>
      {!canEdit && <div className="banner banner-info">Playbook authoring and version changes are ADMIN-only. You may inspect available versions and execute permitted playbooks.</div>}
      {error && <div className="banner banner-error">{error}</div>}
      {notice && <div className="banner banner-success">{notice}</div>}
      <div className="grid-2 playbook-grid">
        <section className="card">
          <div className="card-title">Saved versions</div>
          <div className="form-field">
            <label className="form-label" htmlFor="playbook-choice">Playbook</label>
            <select id="playbook-choice" className="select" value={selectedId} onChange={(e) => selectPlaybook(e.target.value)}>
              <option value="">Create a new playbook</option>
              {playbooks.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name} · v{item.version}{item.enabled ? "" : " · disabled"}
                </option>
              ))}
            </select>
          </div>
          {selectedId && canEdit && (
            <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => void toggleEnabled()}>
              {enabled ? "Disable selected version" : "Enable selected version"}
            </button>
          )}
          <hr className="section-rule" />
          {canExecute && <div className="card-title">Execute a saved playbook</div>}
          {canExecute && <>
          <div className="form-field">
            <label className="form-label" htmlFor="execute-case">Case</label>
            <select id="execute-case" className="select" value={caseId} onChange={(e) => setCaseId(e.target.value)}>
              <option value="">Choose a case</option>
              {cases.map((item) => (
                <option key={item.id} value={item.id}>{item.alert?.external_event_id ?? item.id} · {item.case_status}</option>
              ))}
            </select>
          </div>
          <button type="button" className="btn btn-primary" disabled={busy || !selectedId || !caseId} onClick={() => void execute()}>
            <Play size={15} /> Execute playbook
          </button>
          </>}
        </section>

        {canEdit && <form className="card form-grid" onSubmit={(event) => void savePlaybook(event)}>
          <div className="card-title full">Structured editor</div>
          <div className="form-field">
            <label className="form-label" htmlFor="playbook-name">Name</label>
            <input id="playbook-name" className="input" value={name} disabled={Boolean(selectedId)} required onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="form-field">
            <label className="form-label" htmlFor="playbook-min-severity">Minimum severity</label>
            <select id="playbook-min-severity" className="select" value={configuration.min_severity} onChange={(e) => setConfiguration({ ...configuration, min_severity: e.target.value as AlertSeverity })}>
              {(["LOW", "MEDIUM", "HIGH", "CRITICAL"] as AlertSeverity[]).map((severity) => <option key={severity}>{severity}</option>)}
            </select>
          </div>
          <div className="form-field full">
            <label className="form-label" htmlFor="playbook-description">Description</label>
            <textarea id="playbook-description" className="textarea" rows={2} value={description} required onChange={(e) => setDescription(e.target.value)} />
          </div>
          <div className="form-field full">
            <label className="form-label" htmlFor="playbook-triggers">Trigger alert types (comma-separated; blank matches all)</label>
            <input id="playbook-triggers" className="input" value={triggerText} onChange={(e) => setTriggerText(e.target.value)} placeholder="phishing_suspected, phishing" />
          </div>
          <div className="full">
            <div className="card-title">Ordered steps</div>
            {configuration.steps.length === 0 && <p className="muted">Add allowlisted actions below. A playbook needs at least one enabled step.</p>}
            {configuration.steps.map((step, index) => (
              <div className="playbook-step" key={`${index}-${step.step_type}`}>
                <div className="playbook-step-heading">
                  <strong>{index + 1}. {step.name || step.step_type}</strong>
                  <div className="button-row">
                    <button className="btn btn-icon" type="button" aria-label="Move step up" disabled={index === 0} onClick={() => moveStep(index, -1)}><ArrowUp size={14} /></button>
                    <button className="btn btn-icon" type="button" aria-label="Move step down" disabled={index === configuration.steps.length - 1} onClick={() => moveStep(index, 1)}><ArrowDown size={14} /></button>
                    <button className="btn btn-icon btn-danger" type="button" aria-label="Remove step" onClick={() => {
                      setConfiguration((current) => ({ ...current, steps: current.steps.filter((_, n) => n !== index) }));
                      setParameterTexts((current) => current.filter((_, n) => n !== index));
                    }}><Trash2 size={14} /></button>
                  </div>
                </div>
                <div className="step-controls">
                  <input className="input" aria-label={`Step ${index + 1} name`} value={step.name} onChange={(e) => updateStep(index, { name: e.target.value })} />
                  <select className="select" aria-label={`Step ${index + 1} action`} value={step.step_type} onChange={(e) => {
                    const action = actions.find((item) => item.step_type === e.target.value);
                    updateStep(index, { step_type: e.target.value, requires_approval: Boolean(action?.high_impact) });
                  }}>
                    {actions.map((action) => <option key={action.step_type} value={action.step_type}>{action.label}</option>)}
                  </select>
                </div>
                <label className="inline-check"><input type="checkbox" checked={step.enabled} onChange={(e) => updateStep(index, { enabled: e.target.checked })} /> Enabled</label>
                <label className="inline-check"><input type="checkbox" checked={step.requires_approval} onChange={(e) => updateStep(index, { requires_approval: e.target.checked })} /> Require human approval</label>
                <div className="step-controls">
                  <select className="select" aria-label={`Step ${index + 1} failure behavior`} value={step.failure_behavior} onChange={(e) => updateStep(index, { failure_behavior: e.target.value as PlaybookStepConfig["failure_behavior"] })}>
                    <option value="ABORT">Abort on failure</option><option value="CONTINUE">Continue on failure</option><option value="RETRY">Retry on failure</option>
                  </select>
                  <input className="input" type="number" min={0} max={5} aria-label={`Step ${index + 1} retries`} value={step.max_retries} onChange={(e) => updateStep(index, { max_retries: Number(e.target.value) })} />
                </div>
                <label className="form-label" htmlFor={`step-parameters-${index}`}>Parameters (JSON object)</label>
                <textarea id={`step-parameters-${index}`} className="textarea mono" rows={2} value={parameterTexts[index] ?? "{}"} onChange={(e) => setParameterTexts((current) => current.map((value, n) => n === index ? e.target.value : value))} />
              </div>
            ))}
            <div className="button-row" style={{ marginTop: 10 }}>
              <select className="select" aria-label="Action to add" value={newStepType} onChange={(e) => setNewStepType(e.target.value)}>
                {actions.map((action) => <option key={action.step_type} value={action.step_type}>{action.label}</option>)}
              </select>
              <button type="button" className="btn btn-secondary" onClick={addStep}><Plus size={14} /> Add step</button>
            </div>
          </div>
          <div className="button-row full">
            <button type="submit" className="btn btn-primary" disabled={busy}><Save size={14} /> {busy ? "Saving..." : selectedId ? "Save as new version" : "Create playbook"}</button>
            {selectedId && <span className="muted">Saving creates an immutable version snapshot for future executions.</span>}
          </div>
        </form>}
      </div>
    </div>
  );
}
