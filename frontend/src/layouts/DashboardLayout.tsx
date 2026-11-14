import { useState } from "react";
import {
  Activity,
  BarChart3,
  CheckSquare,
  FileSearch,
  GitBranch,
  LayoutDashboard,
  LogOut,
  Menu,
  RotateCcw,
  ScrollText,
  Settings,
  Shield,
  Webhook,
  X,
  type LucideIcon,
} from "lucide-react";
import type { HealthStatus, NavSectionId, User } from "../types";

interface DashboardLayoutProps {
  activeSection: NavSectionId;
  onSelectSection: (section: NavSectionId) => void;
  user: User;
  health: HealthStatus | null;
  onLogout: () => Promise<void>;
  children: React.ReactNode;
}

export const NAV_ITEMS: Array<{
  id: NavSectionId;
  label: string;
  icon: LucideIcon;
  tag?: string;
}> = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "alerts", label: "Alert Webhook", icon: Webhook },
  { id: "playbooks", label: "Playbook Designer", icon: GitBranch },
  { id: "approvals", label: "Approval Gates", icon: CheckSquare },
  { id: "enrichment", label: "Mock Enrichment", icon: FileSearch },
  { id: "cases", label: "Case Timeline", icon: Activity },
  { id: "rollback", label: "Rollback", icon: RotateCcw },
  { id: "metrics", label: "Performance Metrics", icon: BarChart3 },
  { id: "audit", label: "Audit Logs", icon: ScrollText },
  { id: "admin", label: "Administration", icon: Settings },
];

export function DashboardLayout({
  activeSection,
  onSelectSection,
  user,
  health,
  onLogout,
  children,
}: DashboardLayoutProps) {
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const handleSelect = (id: NavSectionId) => {
    onSelectSection(id);
    setSidebarOpen(false);
  };

  return (
    <div className="app-shell">
      <aside className={`sidebar ${sidebarOpen ? "open" : ""}`}>
        <div className="sidebar-brand">
          <div className="brand-icon">
            <Shield size={18} />
          </div>
          <div>
            <div className="brand-title">IncidentFlow</div>
            <div className="brand-subtitle">SOAR Orchestrator</div>
          </div>
          <button
            type="button"
            className="mobile-menu-btn"
            style={{ marginLeft: "auto" }}
            onClick={() => setSidebarOpen(false)}
            aria-label="Close navigation"
          >
            <X size={16} />
          </button>
        </div>

        <nav className="sidebar-nav" aria-label="Primary Navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${activeSection === item.id ? "active" : ""}`}
                onClick={() => handleSelect(item.id)}
              >
                <Icon size={16} />
                <span>{item.label}</span>
                {item.tag && <span className="nav-tag">{item.tag}</span>}
              </button>
            );
          })}
        </nav>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="mobile-menu-btn"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open navigation"
            >
              <Menu size={18} />
            </button>
            <span className="badge badge-info">Local Simulation</span>
            {health ? (
              <span className="badge badge-success">API: {health.status}</span>
            ) : (
              <span className="badge badge-neutral">API: Checking</span>
            )}
          </div>

          <div className="topbar-right">
            <div style={{ textAlign: "right" }}>
              <div style={{ fontSize: 13, fontWeight: 600 }}>{user.username}</div>
              <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{user.role}</div>
            </div>
            <button type="button" className="btn btn-secondary" onClick={() => void onLogout()}>
              <LogOut size={15} />
              <span>Logout</span>
            </button>
          </div>
        </header>

        <main className="content">{children}</main>
      </div>
    </div>
  );
}
