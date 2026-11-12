export type UserRole = "ADMIN" | "OPERATOR" | "VIEWER";
export type AlertSeverity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type NavSectionId =
  | "overview"
  | "alerts"
  | "playbooks"
  | "approvals"
  | "enrichment"
  | "cases"
  | "rollback"
  | "metrics"
  | "audit"
  | "admin";

export interface User {
  id: string;
  username: string;
  email: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export interface AuthSession {
  user: User;
  csrf_token: string;
  expires_at: string;
}

export interface HealthStatus {
  status: string;
  service: string;
  database: string;
  version: string;
  timestamp: string;
}

export interface AlertIndicators {
  source_ip?: string;
  destination_ip?: string;
  username?: string;
  hostname?: string;
  sender_email?: string;
  url?: string;
  file_hash?: string;
  failed_attempts?: number;
}

export interface AlertSubmitPayload {
  external_event_id: string;
  source: string;
  alert_type: string;
  severity: AlertSeverity;
  title: string;
  description: string;
  indicators: AlertIndicators;
  raw_tags: string[];
  auto_execute?: boolean;
}

export interface AlertRecord {
  id: string;
  external_event_id: string;
  source: string;
  alert_type: string;
  severity: AlertSeverity;
  normalized_payload: Record<string, unknown>;
  processing_status: string;
  submitted_by_id: string | null;
  created_at: string;
}

export interface CaseRecord {
  id: string;
  alert_id: string;
  case_status: string;
  risk_severity: AlertSeverity;
  decision: string | null;
  explanation: string | null;
  assigned_to_id: string | null;
  created_at: string;
  updated_at: string;
  alert?: AlertRecord | null;
}

export interface PlaybookStepConfig {
  name: string;
  step_type: string;
  enabled: boolean;
  parameters: Record<string, unknown>;
  requires_approval: boolean;
  failure_behavior: "ABORT" | "CONTINUE" | "RETRY";
  max_retries: number;
  rollback_action?: string | null;
}

export interface PlaybookConfiguration {
  trigger_alert_types: string[];
  min_severity: AlertSeverity;
  max_retries: number;
  steps: PlaybookStepConfig[];
}

export interface PlaybookRecord {
  id: string;
  name: string;
  description: string;
  version: number;
  enabled: boolean;
  configuration: PlaybookConfiguration;
  created_at: string;
  updated_at: string;
}

export interface ExecutionStepRecord {
  id: string;
  execution_id: string;
  step_order: number;
  step_name: string;
  step_type: string;
  input_summary: Record<string, unknown> | null;
  output_summary: Record<string, unknown> | null;
  status: string;
  explanation: string | null;
  started_at: string | null;
  ended_at: string | null;
}

export interface ExecutionRecord {
  id: string;
  case_id: string;
  playbook_id: string;
  playbook_version: number;
  execution_status: string;
  current_step: string | null;
  retry_count: number;
  max_retries: number;
  retry_metadata: Record<string, unknown> | null;
  duration_ms: number | null;
  started_at: string | null;
  ended_at: string | null;
  steps: ExecutionStepRecord[];
}

export interface ApprovalRecord {
  id: string;
  execution_id: string;
  step_id: string | null;
  requested_action: string;
  target: string | null;
  action_parameters: Record<string, unknown> | null;
  requested_by_id: string;
  decided_by_id: string | null;
  status: string;
  reason: string | null;
  created_at: string;
  decided_at: string | null;
  case_id: string | null;
  requested_by_username: string | null;
  decided_by_username: string | null;
}

export interface EnrichmentRecord {
  id: string;
  case_id: string;
  tool_name: string;
  result: Record<string, unknown>;
  evidence: Record<string, unknown>;
  created_at: string;
}

export interface TimelineRecord {
  id: string;
  case_id: string;
  execution_id: string | null;
  event_name: string;
  actor: string;
  status: string;
  explanation: string;
  evidence: Record<string, unknown>;
  correlation_id: string;
  created_at: string;
}

export interface ContainmentActionRecord {
  id: string;
  execution_id: string;
  case_id: string;
  step_id: string | null;
  action_type: string;
  target: string;
  reversible: boolean;
  original_state: Record<string, unknown>;
  new_state: Record<string, unknown>;
  rollback_state: Record<string, unknown> | null;
  status: string;
  rollback_status: string;
  rollback_reason: string | null;
  created_at: string;
  rolled_back_at: string | null;
}

export interface ClassificationMetrics {
  sample_count: number;
  true_positives: number;
  false_positives: number;
  false_negatives: number;
  true_negatives: number;
  detection_coverage: number | null;
  precision: number | null;
  recall: number | null;
  f1_score: number | null;
  undefined_reasons: string[];
}

export interface ExecutionMetrics {
  total_executions: number;
  active_executions: number;
  completed_executions: number;
  waiting_approval_executions: number;
  failed_executions: number;
  total_steps: number;
  failed_steps: number;
  successful_execution_rate: number | null;
  failed_step_rate: number | null;
  average_playbook_execution_ms: number | null;
  average_decision_latency_ms: number | null;
  total_approvals: number;
  denied_approvals: number;
  approval_denial_rate: number | null;
  total_reversible_actions: number;
  rolled_back_actions: number;
  rollback_success_rate: number | null;
  undefined_reasons: string[];
}

export interface MetricsRecord {
  total_alerts: number;
  total_cases: number;
  open_cases: number;
  pending_approval_cases: number;
  contained_cases: number;
  false_positive_cases: number;
  critical_high_alerts: number;
  live_execution_metrics: ExecutionMetrics;
  live_classification_metrics: ClassificationMetrics;
  fixture_benchmark_metrics: ClassificationMetrics;
  fixture_execution_metrics: ExecutionMetrics;
  historical_series: Array<{
    bucket: string;
    alerts: number;
    executions: number;
    completed: number;
    failed: number;
    avg_decision_latency_ms: number | null;
  }>;
  calculated_at: string;
}

export interface SecurityPolicy {
  allow_self_approval: boolean;
}

export interface SupportedAction {
  step_type: string;
  label: string;
  description: string;
  high_impact: boolean;
}

export interface AlertSubmitResponse {
  alert: AlertRecord;
  case: CaseRecord;
  idempotent_replay: boolean;
  message: string;
}

export interface SecurityFixture {
  fixture_id: string;
  category: string;
  label: string;
  notes: string;
  payload: AlertSubmitPayload;
}

export interface AuditEventRecord {
  id: string;
  actor: string;
  actor_role: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  timestamp: string;
  outcome: "SUCCESS" | "FAILURE" | "DENIED";
  sanitized_metadata: Record<string, unknown>;
  correlation_id: string;
}

export interface ApiErrorEnvelope {
  error: {
    code: string;
    message: string;
    correlation_id: string;
    details?: Array<{ field?: string | null; message: string }>;
  };
}
