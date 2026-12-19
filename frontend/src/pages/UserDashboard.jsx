import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ArcElement, Chart as ChartJS, Legend, Tooltip } from "chart.js";
import { Doughnut } from "react-chartjs-2";
import {
  Activity,
  ArrowRight,
  BellRing,
  FileCheck2,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import api from "../api/client";
import StatCard from "../components/StatCard";
import StatusBadge from "../components/StatusBadge";

ChartJS.register(ArcElement, Tooltip, Legend);

export default function UserDashboard() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);

  const loadDashboard = useCallback(async () => {
    try {
      const res = await api.get("/dashboard/user");
      setData(res.data);
    } catch (err) {
      console.error("Failed to load user dashboard", err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard();
    const timer = setInterval(loadDashboard, 12000);
    return () => clearInterval(timer);
  }, [loadDashboard]);

  if (loading || !data) {
    return (
      <div className="flex items-center justify-center h-64 text-slate-400 text-sm">
        Loading QuantumShield Telemetry...
      </div>
    );
  }

  const { kpis, algorithm_breakdown, risk_distribution, recent_documents, recent_alerts, recent_events } = data;

  const algChart = {
    labels: ["ML-DSA-65 (PQC)", "Ed25519 (Classical)", "Unsigned"],
    datasets: [
      {
        data: [
          algorithm_breakdown["ML-DSA-65"] || 0,
          algorithm_breakdown["Ed25519"] || 0,
          algorithm_breakdown["Unsigned"] || 0,
        ],
        backgroundColor: ["#06b6d4", "#6366f1", "#475569"],
        borderColor: "#0b152b",
        borderWidth: 2,
      },
    ],
  };

  const riskChart = {
    labels: ["Safe", "Suspicious", "High Risk"],
    datasets: [
      {
        data: [
          risk_distribution["Safe"] || 0,
          risk_distribution["Suspicious"] || 0,
          risk_distribution["High Risk"] || 0,
        ],
        backgroundColor: ["#10b981", "#f59e0b", "#ef4444"],
        borderColor: "#0b152b",
        borderWidth: 2,
      },
    ],
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Security & Signature Dashboard</h1>
          <p className="text-sm text-slate-400">
            Monitor PDF integrity, Post-Quantum ML-DSA-65 signatures, and QUBO threat scores in real time.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button onClick={loadDashboard} className="cyber-btn-secondary">
            <RefreshCw className="w-4 h-4" /> Refresh
          </button>
          <Link to="/documents" className="cyber-btn-primary">
            Upload & Sign PDF <ArrowRight className="w-4 h-4" />
          </Link>
        </div>
      </div>

      {/* KPI Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Protected Documents"
          value={kpis.total_documents}
          subtitle={`${kpis.signed_documents} signed • ${kpis.verified_documents} verified`}
          icon={FileCheck2}
          accent="blue"
        />
        <StatCard
          title="Active Signing Keys"
          value={kpis.active_keys}
          subtitle={`${kpis.mldsa_keys} ML-DSA-65 • ${kpis.ed25519_keys} Ed25519`}
          icon={KeyRound}
          accent="cyan"
        />
        <StatCard
          title="Tamper Detections"
          value={kpis.tampered_documents}
          subtitle={`${kpis.open_alerts} open security alerts`}
          icon={ShieldAlert}
          accent={kpis.tampered_documents > 0 ? "rose" : "emerald"}
        />
        <StatCard
          title="Avg QUBO Threat Score"
          value={`${kpis.avg_threat_score}/100`}
          subtitle="ML + Simulated Annealing"
          icon={Activity}
          accent={kpis.avg_threat_score >= 65 ? "rose" : kpis.avg_threat_score >= 35 ? "amber" : "emerald"}
        />
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="cyber-card p-5">
          <h2 className="text-sm font-semibold text-white mb-4">
            Signature Algorithm Adoption (Classical vs Post-Quantum)
          </h2>
          <div className="h-56 flex items-center justify-center">
            <Doughnut
              data={algChart}
              options={{
                maintainAspectRatio: false,
                plugins: {
                  legend: { position: "bottom", labels: { color: "#cbd5e1", font: { size: 12 } } },
                },
              }}
            />
          </div>
        </div>

        <div className="cyber-card p-5">
          <h2 className="text-sm font-semibold text-white mb-4">
            Security Activity Risk Classification
          </h2>
          <div className="h-56 flex items-center justify-center">
            <Doughnut
              data={riskChart}
              options={{
                maintainAspectRatio: false,
                plugins: {
                  legend: { position: "bottom", labels: { color: "#cbd5e1", font: { size: 12 } } },
                },
              }}
            />
          </div>
        </div>
      </div>

      {/* Recent Documents & Alerts */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 cyber-card p-5 overflow-x-auto">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" /> Recent Documents
            </h2>
            <Link to="/documents" className="text-xs text-cyan-400 hover:text-cyan-300 font-medium">
              Manage All →
            </Link>
          </div>
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-blue-900/50 text-slate-400 uppercase text-[11px]">
                <th className="py-2 pr-3">Document</th>
                <th className="py-2 pr-3">Algorithm</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Risk</th>
                <th className="py-2">Score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-blue-900/30">
              {recent_documents.map((doc) => (
                <tr key={doc.id} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pr-3 font-medium text-slate-200 max-w-[180px] truncate">
                    {doc.original_filename}
                  </td>
                  <td className="py-2.5 pr-3">
                    {doc.signature_algorithm ? (
                      <StatusBadge status={doc.signature_algorithm} />
                    ) : (
                      <span className="text-slate-500">—</span>
                    )}
                  </td>
                  <td className="py-2.5 pr-3">
                    <StatusBadge status={doc.status} />
                  </td>
                  <td className="py-2.5 pr-3">
                    <StatusBadge status={doc.risk_level} />
                  </td>
                  <td className="py-2.5 font-mono text-cyan-300">{doc.threat_score}</td>
                </tr>
              ))}
              {recent_documents.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-slate-500">
                    No documents uploaded yet. Upload a PDF to begin.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="cyber-card p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <BellRing className="w-4 h-4 text-rose-400" /> Security Alerts
            </h2>
            <Link to="/alerts" className="text-xs text-cyan-400 hover:text-cyan-300 font-medium">
              View All →
            </Link>
          </div>
          <div className="space-y-3">
            {recent_alerts.map((alert) => (
              <div
                key={alert.id}
                className="p-3 rounded-lg bg-[#070f20] border border-blue-900/50 space-y-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <StatusBadge status={alert.risk_level} />
                  <StatusBadge status={alert.status} />
                </div>
                <p className="text-xs font-semibold text-slate-200">{alert.title}</p>
                <p className="text-[11px] font-mono text-slate-400">
                  Threat Score: {alert.threat_score}/100
                </p>
              </div>
            ))}
            {recent_alerts.length === 0 && (
              <p className="text-xs text-slate-500 py-6 text-center">No active alerts.</p>
            )}
          </div>
        </div>
      </div>

      {/* Recent Telemetry Events */}
      <div className="cyber-card p-5 overflow-x-auto">
        <h2 className="text-sm font-semibold text-white mb-3">Recent Security Telemetry Events</h2>
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-blue-900/50 text-slate-400 uppercase text-[11px]">
              <th className="py-2 pr-3">Event</th>
              <th className="py-2 pr-3">Algorithm</th>
              <th className="py-2 pr-3">RF Prob</th>
              <th className="py-2 pr-3">IF Anomaly</th>
              <th className="py-2 pr-3">QUBO Score</th>
              <th className="py-2 pr-3">Energy</th>
              <th className="py-2">Risk</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-blue-900/30">
            {recent_events.map((ev) => (
              <tr key={ev.id} className="hover:bg-slate-800/30">
                <td className="py-2 pr-3 font-mono text-slate-200">{ev.event_type}</td>
                <td className="py-2 pr-3 text-slate-300">{ev.algorithm_type || "—"}</td>
                <td className="py-2 pr-3 font-mono text-slate-300">
                  {(ev.ml_rf_prob * 100).toFixed(1)}%
                </td>
                <td className="py-2 pr-3 font-mono text-slate-300">
                  {(ev.ml_if_score * 100).toFixed(1)}%
                </td>
                <td className="py-2 pr-3 font-mono text-cyan-300 font-semibold">{ev.qubo_score}</td>
                <td className="py-2 pr-3 font-mono text-indigo-300">{ev.qubo_energy}</td>
                <td className="py-2">
                  <StatusBadge status={ev.risk_level} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
