import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { api } from "../services/api";
import type { AuthSession } from "../types";

vi.mock("../services/api", async () => {
  const actual = await vi.importActual<typeof import("../services/api")>("../services/api");
  return {
    ...actual,
    api: {
      getHealth: vi.fn(),
      login: vi.fn(),
      getMe: vi.fn(),
      logout: vi.fn(),
      listFixtures: vi.fn(),
      submitAlert: vi.fn(),
      listAlerts: vi.fn(),
      listCases: vi.fn(),
      getCase: vi.fn(),
      getCaseTimeline: vi.fn(),
      listPlaybooks: vi.fn(),
      listSupportedActions: vi.fn(),
      createPlaybook: vi.fn(),
      validatePlaybook: vi.fn(),
      updatePlaybook: vi.fn(),
      togglePlaybook: vi.fn(),
      executeCase: vi.fn(),
      analyzeCase: vi.fn(),
      listApprovals: vi.fn(),
      decideApproval: vi.fn(),
      runEnrichment: vi.fn(),
      listCaseEnrichments: vi.fn(),
      listContainmentActions: vi.fn(),
      rollbackAction: vi.fn(),
      getMetrics: vi.fn(),
      evaluateFixtures: vi.fn(),
      getSecurityPolicy: vi.fn(),
      updateSecurityPolicy: vi.fn(),
      listAuditEvents: vi.fn(),
      listUsers: vi.fn(),
      createUser: vi.fn(),
      updateUser: vi.fn(),
    },
  };
});

const MOCK_OPERATOR_SESSION: AuthSession = {
  user: {
    id: "u-op-1",
    username: "socanalyst",
    email: "socanalyst@incidentflow.org",
    role: "OPERATOR",
    is_active: true,
    created_at: "2026-11-27T10:00:00Z",
    updated_at: "2026-11-27T10:00:00Z",
  },
  csrf_token: "csrf-test-token",
  expires_at: "2026-11-27T18:00:00Z",
};

describe("IncidentFlow Frontend Shell", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getHealth).mockResolvedValue({
      status: "healthy",
      service: "IncidentFlow",
      database: "connected",
      version: "0.3.0-part3",
      timestamp: "2026-11-27T10:00:00Z",
    });
    vi.mocked(api.listAlerts).mockResolvedValue([]);
    vi.mocked(api.listCases).mockResolvedValue([]);
    vi.mocked(api.listFixtures).mockResolvedValue([]);
    vi.mocked(api.listPlaybooks).mockResolvedValue([]);
    vi.mocked(api.listApprovals).mockResolvedValue([]);
    vi.mocked(api.getMetrics).mockResolvedValue({
      total_alerts: 0,
      total_cases: 0,
      open_cases: 0,
      pending_approval_cases: 0,
      contained_cases: 0,
      false_positive_cases: 0,
      critical_high_alerts: 0,
      live_execution_metrics: {
        total_executions: 0,
        active_executions: 0,
        completed_executions: 0,
        waiting_approval_executions: 0,
        failed_executions: 0,
        total_steps: 0,
        failed_steps: 0,
        successful_execution_rate: null,
        failed_step_rate: null,
        average_playbook_execution_ms: null,
        average_decision_latency_ms: null,
        total_approvals: 0,
        denied_approvals: 0,
        approval_denial_rate: null,
        total_reversible_actions: 0,
        rolled_back_actions: 0,
        rollback_success_rate: null,
        undefined_reasons: [],
      },
      live_classification_metrics: {
        sample_count: 0,
        true_positives: 0,
        false_positives: 0,
        false_negatives: 0,
        true_negatives: 0,
        detection_coverage: null,
        precision: null,
        recall: null,
        f1_score: null,
        undefined_reasons: [],
      },
      fixture_benchmark_metrics: {
        sample_count: 0,
        true_positives: 0,
        false_positives: 0,
        false_negatives: 0,
        true_negatives: 0,
        detection_coverage: null,
        precision: null,
        recall: null,
        f1_score: null,
        undefined_reasons: [],
      },
      fixture_execution_metrics: {
        total_executions: 0,
        active_executions: 0,
        completed_executions: 0,
        waiting_approval_executions: 0,
        failed_executions: 0,
        total_steps: 0,
        failed_steps: 0,
        successful_execution_rate: null,
        failed_step_rate: null,
        average_playbook_execution_ms: null,
        average_decision_latency_ms: null,
        total_approvals: 0,
        denied_approvals: 0,
        approval_denial_rate: null,
        total_reversible_actions: 0,
        rolled_back_actions: 0,
        rollback_success_rate: null,
        undefined_reasons: [],
      },
      historical_series: [],
      calculated_at: "2026-11-27T10:00:00Z",
    });
  });

  it("renders login screen when unauthenticated", async () => {
    vi.mocked(api.getMe).mockRejectedValue(new Error("Unauthorized"));

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("button", { name: /sign in/i })).toBeInTheDocument();
    });
    expect(screen.getByLabelText(/username/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/password/i)).toBeInTheDocument();
  });

  it("renders all 10 navigation sections and honest empty states when authenticated", async () => {
    vi.mocked(api.getMe).mockResolvedValue(MOCK_OPERATOR_SESSION);

    render(<App />);

    const expectedSections = [
      "Overview",
      "Alert Webhook",
      "Playbook Designer",
      "Approval Gates",
      "Mock Enrichment",
      "Case Timeline",
      "Rollback",
      "Performance Metrics",
      "Audit Logs",
      "Administration",
    ];

    await waitFor(() => {
      expect(screen.getByRole("navigation", { name: /primary navigation/i })).toBeInTheDocument();
    });
    const nav = within(screen.getByRole("navigation", { name: /primary navigation/i }));

    for (const label of expectedSections) {
      expect(nav.getByRole("button", { name: new RegExp(label, "i") })).toBeInTheDocument();
    }

    fireEvent.click(nav.getByRole("button", { name: /performance metrics/i }));
    await waitFor(() => {
      expect(screen.getByText(/No Computed Metrics Yet/i)).toBeInTheDocument();
    });
  });

  it("runs the persisted fixture benchmark from the metrics UI", async () => {
    vi.mocked(api.getMe).mockResolvedValue(MOCK_OPERATOR_SESSION);
    vi.mocked(api.evaluateFixtures).mockImplementation(async () => api.getMetrics());

    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole("navigation", { name: /primary navigation/i })).toBeInTheDocument();
    });
    const nav = within(screen.getByRole("navigation", { name: /primary navigation/i }));
    fireEvent.click(nav.getByRole("button", { name: /performance metrics/i }));
    fireEvent.click(await screen.findByRole("button", { name: /run fixture benchmark/i }));

    await waitFor(() => {
      expect(api.evaluateFixtures).toHaveBeenCalledTimes(1);
      expect(screen.getByText(/Fixture benchmark completed and persisted 0 labeled samples/i)).toBeInTheDocument();
    });
  });

  it("submits a validated alert via Alert Webhook page", async () => {
    vi.mocked(api.getMe).mockResolvedValue(MOCK_OPERATOR_SESSION);
    vi.mocked(api.submitAlert).mockResolvedValue({
      alert: {
        id: "alert-1",
        external_event_id: "evt-test-100",
        source: "siem-sim",
        alert_type: "suspicious_login",
        severity: "HIGH",
        normalized_payload: {},
        processing_status: "VALIDATED",
        submitted_by_id: "u-op-1",
        created_at: "2026-11-27T10:05:00Z",
      },
      case: {
        id: "case-1",
        alert_id: "alert-1",
        case_status: "OPEN",
        risk_severity: "HIGH",
        decision: "PENDING_ANALYSIS",
        explanation: "Alert validated.",
        assigned_to_id: "u-op-1",
        created_at: "2026-11-27T10:05:00Z",
        updated_at: "2026-11-27T10:05:00Z",
      },
      idempotent_replay: false,
      message: "Alert validated, stored, and initial case created.",
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("navigation", { name: /primary navigation/i })).toBeInTheDocument();
    });
    const nav = within(screen.getByRole("navigation", { name: /primary navigation/i }));
    fireEvent.click(nav.getByRole("button", { name: /alert webhook/i }));

    fireEvent.change(screen.getByLabelText(/external event id/i), {
      target: { value: "evt-test-100" },
    });
    fireEvent.change(screen.getByLabelText(/^title$/i), {
      target: { value: "Suspicious login attempt" },
    });
    fireEvent.change(screen.getByLabelText(/description/i), {
      target: { value: "Simulated test alert submission" },
    });
    fireEvent.click(screen.getByRole("button", { name: /submit alert to pipeline/i }));

    await waitFor(() => {
      expect(api.submitAlert).toHaveBeenCalledTimes(1);
    });
    expect(screen.getByText(/Alert Ingested:/i)).toBeInTheDocument();
  });
});
