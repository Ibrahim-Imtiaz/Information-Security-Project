import { FormEvent, useState } from "react";
import { Lock, Shield } from "lucide-react";
import { ApiClientError } from "../services/api";

interface LoginPageProps {
  onLogin: (username: string, password: string) => Promise<unknown>;
}

export function LoginPage({ onLogin }: LoginPageProps) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await onLogin(username.trim(), password);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Unable to reach the IncidentFlow backend.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="login-shell">
      <div className="login-card">
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 18 }}>
          <div className="brand-icon">
            <Shield size={18} />
          </div>
          <div>
            <h1 style={{ margin: 0, fontSize: 18, fontWeight: 700 }}>IncidentFlow</h1>
            <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              Automated Security Response Orchestrator
            </div>
          </div>
        </div>

        {error && <div className="banner banner-error">{error}</div>}

        <form onSubmit={(e) => void handleSubmit(e)} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div className="form-field">
            <label className="form-label" htmlFor="login-username">
              Username
            </label>
            <input
              id="login-username"
              className="input"
              type="text"
              autoComplete="username"
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Enter your SOC username"
            />
          </div>

          <div className="form-field">
            <label className="form-label" htmlFor="login-password">
              Password
            </label>
            <input
              id="login-password"
              className="input"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter password"
            />
          </div>

          <button type="submit" className="btn btn-primary" disabled={submitting} style={{ marginTop: 4 }}>
            <Lock size={15} />
            <span>{submitting ? "Authenticating..." : "Sign In"}</span>
          </button>
        </form>

        <p style={{ margin: "16px 0 0 0", fontSize: 12, color: "var(--text-muted)" }}>
          Local simulation platform. Accounts are provisioned via the administrator CLI or Administration module.
        </p>
      </div>
    </div>
  );
}
