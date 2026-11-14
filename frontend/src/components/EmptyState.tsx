import type { ReactNode } from "react";

interface EmptyStateProps {
  icon: ReactNode;
  title: string;
  description: string;
  badge?: string;
}

export function EmptyState({ icon, title, description, badge }: EmptyStateProps) {
  return (
    <div className="empty-state">
      <div style={{ color: "var(--accent-hover)", display: "inline-flex" }}>{icon}</div>
      {badge && (
        <div style={{ marginTop: 8 }}>
          <span className="badge badge-neutral">{badge}</span>
        </div>
      )}
      <h3>{title}</h3>
      <p>{description}</p>
    </div>
  );
}
