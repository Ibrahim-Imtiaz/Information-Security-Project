import type {
  AlertRecord,
  AlertSubmitPayload,
  AlertSubmitResponse,
  ApiErrorEnvelope,
  ApprovalRecord,
  AuditEventRecord,
  AuthSession,
  CaseRecord,
  ContainmentActionRecord,
  EnrichmentRecord,
  MetricsRecord,
  PlaybookConfiguration,
  PlaybookRecord,
  HealthStatus,
  SecurityPolicy,
  SecurityFixture,
  SupportedAction,
  TimelineRecord,
  User,
  UserRole,
} from "../types";

const API_BASE = "/api/v1";

let csrfTokenMemory: string | null = null;

export function setCsrfToken(token: string | null): void {
  csrfTokenMemory = token;
}

export class ApiClientError extends Error {
  code: string;
  status: number;
  correlationId?: string;
  details: Array<{ field?: string | null; message: string }>;

  constructor(
    message: string,
    status: number,
    code = "API_ERROR",
    correlationId?: string,
    details: Array<{ field?: string | null; message: string }> = []
  ) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
    this.correlationId = correlationId;
    this.details = details;
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method || "GET").toUpperCase();
  const headers = new Headers(init.headers);

  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method) && csrfTokenMemory) {
    headers.set("X-CSRF-Token", csrfTokenMemory);
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
    credentials: "include",
  });

  if (!response.ok) {
    let parsed: ApiErrorEnvelope | null = null;
    try {
      parsed = (await response.json()) as ApiErrorEnvelope;
    } catch {
      parsed = null;
    }
    if (parsed?.error) {
      throw new ApiClientError(
        parsed.error.message,
        response.status,
        parsed.error.code,
        parsed.error.correlation_id,
        parsed.error.details || []
      );
    }
    throw new ApiClientError(
      `Request failed with status ${response.status}`,
      response.status
    );
  }

  return (await response.json()) as T;
}

export const api = {
  getHealth: () => request<HealthStatus>("/health"),

  login: async (username: string, password: string): Promise<AuthSession> => {
    const session = await request<AuthSession>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    setCsrfToken(session.csrf_token);
    return session;
  },

  getMe: async (): Promise<AuthSession> => {
    const session = await request<AuthSession>("/auth/me");
    setCsrfToken(session.csrf_token);
    return session;
  },

  logout: async (): Promise<void> => {
    try {
      await request<{ message: string }>("/auth/logout", { method: "POST" });
    } finally {
      setCsrfToken(null);
    }
  },

  listFixtures: () => request<SecurityFixture[]>("/fixtures"),

  submitAlert: (payload: AlertSubmitPayload, idempotencyKey?: string) =>
    request<AlertSubmitResponse>("/alerts", {
      method: "POST",
      headers: idempotencyKey ? { "Idempotency-Key": idempotencyKey } : undefined,
      body: JSON.stringify(payload),
    }),

  listAlerts: () => request<AlertRecord[]>("/alerts"),

  listCases: (filters: {
    search?: string;
    severity?: string;
    status?: string;
    alert_type?: string;
    date_from?: string;
    date_to?: string;
  } = {}) => {
    const query = new URLSearchParams();
    Object.entries(filters).forEach(([key, value]) => {
      if (value) query.set(key, value);
    });
    const suffix = query.toString() ? `?${query.toString()}` : "";
    return request<CaseRecord[]>(`/cases${suffix}`);
  },

  getCase: (caseId: string) => request<CaseRecord & {
    executions: import("../types").ExecutionRecord[];
    timeline_events: TimelineRecord[];
    decisions: Array<Record<string, unknown>>;
    enrichments: EnrichmentRecord[];
    containment_actions: ContainmentActionRecord[];
  }>(`/cases/${caseId}`),

  getCaseTimeline: (caseId: string) => request<TimelineRecord[]>(`/cases/${caseId}/timeline`),

  listPlaybooks: () => request<PlaybookRecord[]>("/playbooks"),

  listSupportedActions: () => request<SupportedAction[]>("/playbooks/actions"),

  createPlaybook: (payload: {
    name: string;
    description: string;
    enabled: boolean;
    configuration: PlaybookConfiguration;
  }) => request<PlaybookRecord>("/playbooks", { method: "POST", body: JSON.stringify(payload) }),

  validatePlaybook: (configuration: PlaybookConfiguration) =>
    request<{ valid: boolean; errors: string[]; warnings: string[] }>("/playbooks/validate", {
      method: "POST",
      body: JSON.stringify(configuration),
    }),

  updatePlaybook: (
    playbookId: string,
    payload: { description?: string; enabled?: boolean; configuration?: PlaybookConfiguration }
  ) => request<PlaybookRecord>(`/playbooks/${playbookId}`, { method: "PUT", body: JSON.stringify(payload) }),

  togglePlaybook: (playbookId: string, enabled: boolean) =>
    request<PlaybookRecord>(`/playbooks/${playbookId}/toggle`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    }),

  executeCase: (caseId: string, playbookId?: string) =>
    request<import("../types").ExecutionRecord>(`/cases/${caseId}/execute`, {
      method: "POST",
      body: JSON.stringify(playbookId ? { playbook_id: playbookId } : {}),
    }),

  analyzeCase: (caseId: string) =>
    request<Record<string, unknown>>(`/cases/${caseId}/analyze`, { method: "POST" }),

  listApprovals: (status?: string) =>
    request<ApprovalRecord[]>(`/approvals${status ? `?status=${encodeURIComponent(status)}` : ""}`),

  decideApproval: (approvalId: string, decision: "APPROVED" | "DENIED", reason: string) =>
    request<ApprovalRecord>(`/approvals/${approvalId}/${decision === "APPROVED" ? "approve" : "deny"}`, {
      method: "POST",
      body: JSON.stringify({ decision, reason }),
    }),

  runEnrichment: (payload: { case_id: string; tool_name: string; indicator_value: string }) =>
    request<EnrichmentRecord>("/enrichment/lookup", { method: "POST", body: JSON.stringify(payload) }),

  listCaseEnrichments: (caseId: string) => request<EnrichmentRecord[]>(`/enrichment/case/${caseId}`),

  listContainmentActions: (caseId?: string) =>
    request<ContainmentActionRecord[]>(
      `/rollback/actions${caseId ? `?case_id=${encodeURIComponent(caseId)}` : ""}`
    ),

  rollbackAction: (actionId: string, reason: string) =>
    request<ContainmentActionRecord>(`/rollback/actions/${actionId}`, {
      method: "POST",
      body: JSON.stringify({ reason, confirm_high_impact: true }),
    }),

  getMetrics: (filters: {
    date_from?: string;
    date_to?: string;
    alert_type?: string;
    playbook_id?: string;
  } = {}) => {
    const query = new URLSearchParams();
    Object.entries(filters).forEach(([key, value]) => {
      if (value) query.set(key, value);
    });
    const suffix = query.toString() ? `?${query.toString()}` : "";
    return request<MetricsRecord>(`/metrics/summary${suffix}`);
  },

  evaluateFixtures: () =>
    request<MetricsRecord>("/metrics/evaluate-fixtures", { method: "POST" }),

  getSecurityPolicy: () => request<SecurityPolicy>("/settings/security-policy"),

  updateSecurityPolicy: (allow_self_approval: boolean) =>
    request<SecurityPolicy>("/settings/security-policy", {
      method: "PUT",
      body: JSON.stringify({ allow_self_approval }),
    }),

  listAuditEvents: () => request<AuditEventRecord[]>("/audit-events"),

  listUsers: () => request<User[]>("/users"),

  createUser: (payload: {
    username: string;
    email: string;
    password: string;
    role: UserRole;
  }) =>
    request<User>("/users", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  updateUser: (userId: string, payload: { role?: UserRole; is_active?: boolean }) =>
    request<User>(`/users/${userId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
};
