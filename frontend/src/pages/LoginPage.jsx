import React, { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { AlertCircle, Lock, Mail, Shield, Sparkles } from "lucide-react";
import { useAuth } from "../context/AuthContext";

export default function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const user = await login(email, password);
      navigate(user.role === "admin" ? "/admin" : "/dashboard");
    } catch (err) {
      setError(err.response?.data?.detail || "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  };

  const fillDemo = (demoEmail, demoPass) => {
    setEmail(demoEmail);
    setPassword(demoPass);
  };

  return (
    <div className="min-h-screen bg-[#050b18] flex items-center justify-center p-4 relative overflow-hidden">
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_top_right,rgba(6,182,212,0.14),transparent_45%),radial-gradient(circle_at_bottom_left,rgba(59,130,246,0.14),transparent_45%)] pointer-events-none" />

      <div className="w-full max-w-md cyber-card p-8 relative z-10 border-blue-800/60">
        <div className="flex items-center gap-3 mb-6">
          <div className="p-3 rounded-xl bg-gradient-to-br from-blue-600 to-cyan-500 shadow-glow">
            <Shield className="w-7 h-7 text-white" />
          </div>
          <div>
            <h1 className="text-2xl font-bold text-white tracking-tight">QuantumShield</h1>
            <p className="text-xs text-cyan-400 font-medium">
              Quantum-Inspired Cyber Threat & PQC Signature Security
            </p>
          </div>
        </div>

        {error && (
          <div className="mb-4 p-3 rounded-lg bg-rose-500/15 border border-rose-500/40 text-rose-200 text-xs flex items-start gap-2">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-1.5">Email Address</label>
            <div className="relative">
              <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
              <input
                type="email"
                required
                className="cyber-input pl-10"
                placeholder="analyst@quantumshield.io"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-1.5">Password</label>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
              <input
                type="password"
                required
                className="cyber-input pl-10"
                placeholder="••••••••"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
          </div>

          <button type="submit" disabled={submitting} className="cyber-btn-primary w-full py-2.5">
            {submitting ? "Authenticating..." : "Sign In to QuantumShield"}
          </button>
        </form>

        {/* Quick Demo Access */}
        <div className="mt-6 pt-5 border-t border-blue-900/50">
          <p className="text-[11px] uppercase tracking-wider text-slate-400 font-semibold mb-2.5 flex items-center gap-1.5">
            <Sparkles className="w-3.5 h-3.5 text-cyan-400" /> Demo Accounts (Seeded in PostgreSQL)
          </p>
          <div className="grid grid-cols-2 gap-2.5">
            <button
              type="button"
              onClick={() => fillDemo("analyst@quantumshield.io", "User@123")}
              className="p-2.5 rounded-lg bg-[#070f20] hover:bg-slate-800/80 border border-blue-900/60 text-left transition"
            >
              <div className="text-xs font-semibold text-cyan-300">Standard User</div>
              <div className="text-[11px] text-slate-400 truncate">analyst@quantumshield.io</div>
            </button>
            <button
              type="button"
              onClick={() => fillDemo("admin@quantumshield.io", "Admin@123")}
              className="p-2.5 rounded-lg bg-[#070f20] hover:bg-slate-800/80 border border-blue-900/60 text-left transition"
            >
              <div className="text-xs font-semibold text-indigo-300">SOC Admin</div>
              <div className="text-[11px] text-slate-400 truncate">admin@quantumshield.io</div>
            </button>
          </div>
        </div>

        <p className="mt-5 text-center text-xs text-slate-400">
          New to QuantumShield?{" "}
          <Link to="/register" className="text-cyan-400 hover:text-cyan-300 font-semibold">
            Create an account
          </Link>
        </p>
      </div>
    </div>
  );
}
