import type { AlertSeverity } from "../types";

export function SeverityBadge({ severity }: { severity: AlertSeverity | string }) {
  const normalized = severity.toUpperCase();
  const cls =
    normalized === "CRITICAL"
      ? "badge-danger"
      : normalized === "HIGH"
        ? "badge-warning"
        : normalized === "MEDIUM"
          ? "badge-info"
          : "badge-neutral";
  return <span className={`badge ${cls}`}>{normalized}</span>;
}
