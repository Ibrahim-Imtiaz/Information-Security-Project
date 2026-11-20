import { FormEvent, useCallback, useEffect, useState } from "react";
import { UserPlus, Users } from "lucide-react";
import { api, ApiClientError } from "../services/api";
import type { User, UserRole } from "../types";

export function AdministrationPage({ user }: { user: User }) {
  const [users, setUsers] = useState<User[]>([]);
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<UserRole>("OPERATOR");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [allowSelfApproval, setAllowSelfApproval] = useState(false);

  const loadUsers = useCallback(async () => {
    if (user.role !== "ADMIN") return;
    try {
      const [rows, policy] = await Promise.all([api.listUsers(), api.getSecurityPolicy()]);
      setUsers(rows);
      setAllowSelfApproval(policy.allow_self_approval);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load users.");
    }
  }, [user.role]);

  useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  if (user.role !== "ADMIN") {
    return (
      <div>
        <div className="page-header">
          <h1 className="page-title">Administration</h1>
          <p className="page-desc">User accounts, RBAC assignments, and platform configuration.</p>
        </div>
        <div className="banner banner-error">
          Access Restricted: Administrative controls require the ADMIN role (enforced server-side).
        </div>
      </div>
    );
  }

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setSubmitting(true);
    try {
      const created = await api.createUser({ username: username.trim(), email: email.trim(), password, role });
      setNotice(`Created user ${created.username} (${created.role}).`);
      setUsername("");
      setEmail("");
      setPassword("");
      await loadUsers();
    } catch (err) {
      if (err instanceof ApiClientError) {
        const detailMsg = err.details.map((d) => `${d.field ?? "field"}: ${d.message}`).join("; ");
        setError(detailMsg ? `${err.message} — ${detailMsg}` : `${err.message} (${err.code})`);
      } else {
        setError("Failed to create user.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  const toggleActive = async (target: User) => {
    setError(null);
    setNotice(null);
    try {
      await api.updateUser(target.id, { is_active: !target.is_active });
      await loadUsers();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to update user.");
    }
  };

  const updateSelfApproval = async (allow: boolean) => {
    setError(null);
    setNotice(null);
    try {
      const policy = await api.updateSecurityPolicy(allow);
      setAllowSelfApproval(policy.allow_self_approval);
      setNotice(`Self-approval policy ${allow ? "enabled" : "disabled"}.`);
    } catch (err) {
      setError(err instanceof ApiClientError ? `${err.message} (${err.code})` : "Could not update approval policy.");
    }
  };

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">Administration</h1>
        <p className="page-desc">
          Manage local RBAC accounts (ADMIN, OPERATOR, VIEWER). Passwords are hashed with Argon2id on the server.
        </p>
      </div>

      {error && <div className="banner banner-error">{error}</div>}
      {notice && <div className="banner banner-success">{notice}</div>}

      <div className="grid-2" style={{ alignItems: "start" }}>
        <div className="card full">
          <div className="card-title">Approval separation of duties</div>
          <p className="muted">By default, users cannot approve or deny their own requests. Changing this administrator policy is recorded in configuration history and the audit log.</p>
          <label className="inline-check">
            <input type="checkbox" checked={allowSelfApproval} onChange={(e) => void updateSelfApproval(e.target.checked)} />
            Allow requesters to approve or deny their own simulated actions
          </label>
        </div>
        <div className="card">
          <div className="card-title">
            <UserPlus size={16} color="var(--accent-hover)" />
            <span>Provision User Account</span>
          </div>
          <form onSubmit={(e) => void handleCreate(e)} className="form-grid">
            <div className="form-field">
              <label className="form-label" htmlFor="new-username">
                Username
              </label>
              <input
                id="new-username"
                className="input"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="analyst01"
              />
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="new-role">
                Role
              </label>
              <select
                id="new-role"
                className="select"
                value={role}
                onChange={(e) => setRole(e.target.value as UserRole)}
              >
                <option value="OPERATOR">OPERATOR</option>
                <option value="VIEWER">VIEWER</option>
                <option value="ADMIN">ADMIN</option>
              </select>
            </div>

            <div className="form-field full">
              <label className="form-label" htmlFor="new-email">
                Email
              </label>
              <input
                id="new-email"
                className="input"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst01@incidentflow.org"
              />
            </div>

            <div className="form-field full">
              <label className="form-label" htmlFor="new-password">
                Password (min 12 chars, 3 character classes)
              </label>
              <input
                id="new-password"
                className="input"
                type="password"
                required
                minLength={12}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>

            <div className="form-field full">
              <button type="submit" className="btn btn-primary" disabled={submitting}>
                <UserPlus size={15} />
                <span>{submitting ? "Creating..." : "Create User"}</span>
              </button>
            </div>
          </form>
        </div>

        <div className="card">
          <div className="card-title">
            <Users size={16} color="var(--accent-hover)" />
            <span>Registered Accounts</span>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Username</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td>
                      <div>{u.username}</div>
                      <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{u.email}</div>
                    </td>
                    <td>
                      <span className="badge badge-info">{u.role}</span>
                    </td>
                    <td>
                      <span className={`badge ${u.is_active ? "badge-success" : "badge-danger"}`}>
                        {u.is_active ? "Active" : "Disabled"}
                      </span>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-secondary"
                        disabled={u.id === user.id}
                        onClick={() => void toggleActive(u)}
                      >
                        {u.is_active ? "Disable" : "Enable"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
