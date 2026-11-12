import { useEffect, useState } from "react";
import { useAuth } from "./hooks/useAuth";
import { DashboardLayout } from "./layouts/DashboardLayout";
import { AdministrationPage } from "./pages/AdministrationPage";
import { AlertWebhookPage } from "./pages/AlertWebhookPage";
import { AuditLogsPage } from "./pages/AuditLogsPage";
import { ApprovalsPage } from "./pages/ApprovalsPage";
import { CaseTimelinePage } from "./pages/CaseTimelinePage";
import { EnrichmentPage } from "./pages/EnrichmentPage";
import { LoginPage } from "./pages/LoginPage";
import { MetricsPage } from "./pages/MetricsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { PlaybookDesignerPage } from "./pages/PlaybookDesignerPage";
import { RollbackPage } from "./pages/RollbackPage";
import { api } from "./services/api";
import type { HealthStatus, NavSectionId } from "./types";

export function App() {
  const { session, loading, login, logout } = useAuth();
  const [section, setSection] = useState<NavSectionId>("overview");
  const [health, setHealth] = useState<HealthStatus | null>(null);

  useEffect(() => {
    let active = true;
    api
      .getHealth()
      .then((res) => {
        if (active) setHealth(res);
      })
      .catch(() => {
        if (active) setHealth(null);
      });
    return () => {
      active = false;
    };
  }, []);

  if (loading) {
    return (
      <div className="login-shell">
        <div className="card">Initializing IncidentFlow session...</div>
      </div>
    );
  }

  if (!session) {
    return <LoginPage onLogin={login} />;
  }

  const renderSection = () => {
    switch (section) {
      case "overview":
        return <OverviewPage user={session.user} health={health} onNavigate={setSection} />;
      case "alerts":
        return <AlertWebhookPage user={session.user} />;
      case "cases":
        return <CaseTimelinePage user={session.user} />;
      case "playbooks":
        return <PlaybookDesignerPage user={session.user} />;
      case "approvals":
        return <ApprovalsPage user={session.user} />;
      case "enrichment":
        return <EnrichmentPage user={session.user} />;
      case "rollback":
        return <RollbackPage user={session.user} />;
      case "metrics":
        return <MetricsPage user={session.user} />;
      case "audit":
        return <AuditLogsPage user={session.user} />;
      case "admin":
        return <AdministrationPage user={session.user} />;
      default:
        return null;
    }
  };

  return (
    <DashboardLayout
      activeSection={section}
      onSelectSection={setSection}
      user={session.user}
      health={health}
      onLogout={logout}
    >
      {renderSection()}
    </DashboardLayout>
  );
}

export default App;
