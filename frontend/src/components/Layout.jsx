import React, { useState } from "react";
import { Link, NavLink, useNavigate } from "react-router-dom";
import {
  Activity,
  Bell,
  Cpu,
  FileCheck2,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Shield,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";
import StatusBadge from "./StatusBadge";

export default function Layout({ children }) {
  const { user, logout, livePulse } = useAuth();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const navItems = [
    { to: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
    { to: "/documents", label: "Documents & Sign", icon: FileCheck2 },
    { to: "/keys", label: "Crypto Keys (PQC)", icon: KeyRound },
    { to: "/alerts", label: "Alerts & Activity", icon: Bell, badge: livePulse.open_alerts_count },
    { to: "/threat-lab", label: "ML & QUBO Lab", icon: Cpu },
  ];

  if (user?.role === "admin") {
    navItems.push({ to: "/admin", label: "Admin SOC Analytics", icon: ShieldAlert });
  }

  const handleLogout = () => {
    logout();
    navigate("/login");
  };

  return (
    <div className="min-h-screen bg-[#050b18] text-slate-100 flex">
      {/* Mobile overlay */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed lg:static inset-y-0 left-0 z-40 w-64 bg-[#071022] border-r border-blue-900/50 flex flex-col transition-transform duration-200 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"
        }`}
      >
        <div className="h-16 px-5 flex items-center justify-between border-b border-blue-900/50">
          <Link to="/dashboard" className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-gradient-to-br from-blue-600 to-cyan-500 shadow-glow">
              <Shield className="w-5 h-5 text-white" />
            </div>
            <div>
              <span className="font-bold text-base tracking-tight text-white">QuantumShield</span>
              <p className="text-[10px] uppercase tracking-widest text-cyan-400 font-semibold">
                PQC + QUBO SOC
              </p>
            </div>
          </Link>
          <button
            className="lg:hidden text-slate-400 hover:text-white"
            onClick={() => setSidebarOpen(false)}
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                onClick={() => setSidebarOpen(false)}
                className={({ isActive }) =>
                  `flex items-center justify-between px-3.5 py-2.5 rounded-lg text-sm font-medium transition ${
                    isActive
                      ? "bg-gradient-to-r from-blue-600/25 to-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                      : "text-slate-400 hover:text-slate-100 hover:bg-slate-800/50"
                  }`
                }
              >
                <span className="flex items-center gap-3">
                  <Icon className="w-4 h-4" />
                  {item.label}
                </span>
                {item.badge > 0 && (
                  <span className="px-2 py-0.5 text-[11px] font-bold rounded-full bg-rose-500 text-white">
                    {item.badge}
                  </span>
                )}
              </NavLink>
            );
          })}
        </nav>

        <div className="p-4 border-t border-blue-900/50 space-y-3">
          <div className="bg-[#0b152b] border border-blue-900/50 rounded-lg p-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-white truncate">{user?.full_name}</span>
              <span className="px-2 py-0.5 text-[10px] font-bold uppercase rounded bg-blue-500/20 text-cyan-300 border border-cyan-500/30">
                {user?.role}
              </span>
            </div>
            <p className="text-[11px] text-slate-400 truncate mt-0.5">{user?.email}</p>
          </div>
          <button
            onClick={handleLogout}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-xs font-semibold text-rose-300 bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 transition"
          >
            <LogOut className="w-4 h-4" />
            Sign Out
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 bg-[#071022]/85 backdrop-blur-md border-b border-blue-900/50 px-4 lg:px-6 flex items-center justify-between sticky top-0 z-20">
          <div className="flex items-center gap-3">
            <button
              className="lg:hidden p-2 rounded-lg text-slate-300 hover:bg-slate-800"
              onClick={() => setSidebarOpen(true)}
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="hidden sm:flex items-center gap-2 text-xs text-slate-400">
              <Activity className="w-4 h-4 text-cyan-400 animate-pulse" />
              <span>Real-Time QUBO Threat Posture:</span>
              <StatusBadge status={livePulse.latest_risk_level || "Safe"} />
              <span className="font-mono text-cyan-300">
                ({Number(livePulse.latest_threat_score || 0).toFixed(1)}/100)
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <div className="hidden md:flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0b152b] border border-blue-900/50 text-xs text-slate-300">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>NIST FIPS 204 ML-DSA-65 + Ed25519</span>
            </div>
            <Link
              to="/alerts"
              className="relative p-2 rounded-lg bg-[#0b152b] border border-blue-900/50 text-slate-300 hover:text-cyan-300 hover:border-cyan-500/40 transition"
              title="Security Alerts"
            >
              <Bell className="w-5 h-5" />
              {livePulse.open_alerts_count > 0 && (
                <span className="absolute -top-1 -right-1 w-5 h-5 rounded-full bg-rose-500 text-white text-[10px] font-bold flex items-center justify-center">
                  {livePulse.open_alerts_count}
                </span>
              )}
            </Link>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6 max-w-7xl w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
