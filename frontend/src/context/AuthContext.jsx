import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import api from "../api/client";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => {
    try {
      const raw = localStorage.getItem("qs_user");
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  });
  const [token, setToken] = useState(() => localStorage.getItem("qs_token"));
  const [loading, setLoading] = useState(Boolean(localStorage.getItem("qs_token")));
  const [livePulse, setLivePulse] = useState({
    open_alerts_count: 0,
    latest_alert: null,
    latest_risk_level: "Safe",
    latest_threat_score: 5.0,
  });

  const logout = useCallback(() => {
    localStorage.removeItem("qs_token");
    localStorage.removeItem("qs_user");
    setToken(null);
    setUser(null);
  }, []);

  const refreshUser = useCallback(async () => {
    const saved = localStorage.getItem("qs_token");
    if (!saved) {
      setLoading(false);
      return;
    }
    try {
      const { data } = await api.get("/auth/me");
      setUser(data);
      localStorage.setItem("qs_user", JSON.stringify(data));
    } catch {
      logout();
    } finally {
      setLoading(false);
    }
  }, [logout]);

  const fetchLivePulse = useCallback(async () => {
    if (!localStorage.getItem("qs_token")) return;
    try {
      const { data } = await api.get("/dashboard/live-pulse");
      setLivePulse(data);
    } catch {
      // ignore transient errors
    }
  }, []);

  useEffect(() => {
    refreshUser();
  }, [refreshUser]);

  useEffect(() => {
    if (!token) return;
    fetchLivePulse();
    const timer = setInterval(fetchLivePulse, 8000);
    return () => clearInterval(timer);
  }, [token, fetchLivePulse]);

  const login = async (email, password) => {
    const { data } = await api.post("/auth/login", { email, password });
    localStorage.setItem("qs_token", data.access_token);
    localStorage.setItem("qs_user", JSON.stringify(data.user));
    setToken(data.access_token);
    setUser(data.user);
    return data.user;
  };

  const register = async (full_name, email, password) => {
    const { data } = await api.post("/auth/register", {
      full_name,
      email,
      password,
      role: "user",
    });
    localStorage.setItem("qs_token", data.access_token);
    localStorage.setItem("qs_user", JSON.stringify(data.user));
    setToken(data.access_token);
    setUser(data.user);
    return data.user;
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        loading,
        livePulse,
        fetchLivePulse,
        login,
        register,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}
