import { useCallback, useEffect, useState } from "react";
import { api, ApiClientError } from "../services/api";
import type { AuthSession } from "../types";

export function useAuth() {
  const [session, setSession] = useState<AuthSession | null>(null);
  const [loading, setLoading] = useState<boolean>(true);

  const refreshSession = useCallback(async () => {
    try {
      const current = await api.getMe();
      setSession(current);
    } catch {
      setSession(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshSession();
  }, [refreshSession]);

  const login = async (username: string, password: string) => {
    const auth = await api.login(username, password);
    setSession(auth);
    return auth;
  };

  const logout = async () => {
    try {
      await api.logout();
    } catch (err) {
      if (!(err instanceof ApiClientError)) {
        throw err;
      }
    } finally {
      setSession(null);
    }
  };

  return { session, loading, login, logout, refreshSession };
}
