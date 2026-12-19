import React, { useCallback, useEffect, useState } from "react";
import {
  ArcElement,
  BarElement,
  CategoryScale,
  Chart as ChartJS,
  Filler,
  Legend,
  LinearScale,
  LineElement,
  PointElement,
  Tooltip,
} from "chart.js";
import { Bar, Doughnut, Line } from "react-chartjs-2";
import {
  Cpu,
  Download,
  FileSpreadsheet,
  RefreshCw,
  ShieldAlert,
  Users,
} from "lucide-react";
import api from "../api/client";
import StatCard from "../components/StatCard";
import StatusBadge from "../components/StatusBadge";

ChartJS.register(
  ArcElement,
  BarElement,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Tooltip,
  Legend,
  Filler
);

export default function AdminDashboard() {
  const [dashboard, setDashboard] = useState(null);
  const [users, setUsers] = useState([]);
  const [history, setHistory] = useState([]);
  const [verdictFilter, setVerdictFilter] = useState("");
  const [retraining, setRetraining] = useState(false);

  const loadAdminData = useCallback(async () => {
    try {
      const histUrl = verdictFilter
        ? `/reports/verification-history?scope=all&verdict=${verdictFilter}&limit=40`
        : "/reports/verification-history?scope=all&limit=40";
      const [dRes, uRes, hRes] = await Promise.all([
        api.get("/dashboard/admin"),
        api.get("/auth/users"),
        api.get(histUrl),
      ]);
      setDashboard(dRes.data);
      setUsers(uRes.data);
      setHistory(hRes.data);
    } catch (err) {
      console.error("Admin dashboard load failed", err);
    }
  }, [verdictFilter]);

  useEffect(() => {
    loadAdminData();
    const timer = setInterval(loadAdminData, 15000);
    return () => clearInterval(timer);
  }, [loadAdminData]);

  const handleToggleUser = async (u) => {
    await api.patch(`/auth/users/${u.id}/status`, { is_active: !u.is_active });
    await loadAdminData();
  };

  const handleRetrain = async () => {
    setRetraining(true);
    try {
      await api.post("/reports/ml-retrain");
      await loadAdminData();
    } finally {
      setRetraining(false);
    }
  };

  const handleExport = async (type) => {
    const res = await api.get(`/reports/export/${type}?scope=all`, { responseType: "blob" });
    const ext = type === "pdf" ? "pdf" : "csv";
    const mime = type === "pdf" ? "application/pdf" : "text/csv";
    const url = window.URL.createObjectURL(new Blob([res.data], { type: mime }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `quantumshield_report.${ext}`;
    a.click();
    window.URL.revokeObjectURL(url);
  };

  if (!dashboard) {
    return (
      <div className="flex items-center justify-center h-64 text-slate-400 text-sm">
        Loading SOC Admin Analytics...
      </div>
    );
  }

  const { kpis, risk_distribution, timeline, algorithm_comparison, ml_metrics } = dashboard;

  const timelineChart = {
    labels: timeline.map((t) => t.date),
    datasets: [
      {
        label: "Safe",
        data: timeline.map((t) => t.Safe),
        borderColor: "#10b981",
        backgroundColor: "rgba(16, 185, 129, 0.14)",
        fill: true,
        tension: 0.35,
      },
      {
        label: "Suspicious",
        data: timeline.map((t) => t.Suspicious),
        borderColor: "#f59e0b",
        backgroundColor: "rgba(245, 158, 11, 0.12)",
        fill: true,
        tension: 0.35,
      },
      {
        label: "High Risk",
        data: timeline.map((t) => t["High Risk"]),
        borderColor: "#ef4444",
        backgroundColor: "rgba(239, 68, 68, 0.16)",
        fill: true,
        tension: 0.35,
      },
    ],
  };

  const riskDoughnut = {
    labels: ["Safe", "Suspicious", "High Risk"],
    datasets: [
      {
        data: [
          risk_distribution.Safe || 0,
          risk_distribution.Suspicious || 0,
          risk_distribution["High Risk"] || 0,
        ],
        backgroundColor: ["#10b981", "#f59e0b", "#ef4444"],
        borderColor: "#0b152b",
        borderWidth: 2,
      },
    ],
  };

  const importances = ml_metrics?.random_forest?.feature_importances || {};
  const importanceBar = {
    labels: Object.keys(importances),
    datasets: [
      {
        label: "Random Forest Feature Importance",
        data: Object.values(importances),
        backgroundColor: "#06b6d4",
        borderRadius: 4,
      },
    ],
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">SOC Admin Analytics & Audit Center</h1>
          <p className="text-sm text-slate-400">
            Global visibility into PQC adoption, ML & QUBO threat trends, verification logs, and compliance reports.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <button onClick={() => handleExport("csv")} className="cyber-btn-secondary">
            <FileSpreadsheet className="w-4 h-4 text-emerald-400" /> Export CSV
          </button>
          <button onClick={() => handleExport("pdf")} className="cyber-btn-primary">
            <Download className="w-4 h-4" /> Download PDF Audit Report
          </button>
        </div>
      </div>

      {/* KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Registered Users"
          value={kpis.total_users}
          subtitle={`${kpis.active_users} active • ${kpis.active_keys} crypto keys`}
          icon={Users}
          accent="blue"
        />
        <StatCard
          title="PQC (ML-DSA-65) Adoption"
          value={`${kpis.pqc_adoption_pct}%`}
          subtitle={`${kpis.signed_documents} signed / ${kpis.total_documents} docs`}
          icon={Cpu}
          accent="cyan"
        />
        <StatCard
          title="Tampering & Forgeries"
          value={kpis.tampered_detections}
          subtitle={`${kpis.total_verifications} total verifications`}
          icon={ShieldAlert}
          accent="rose"
        />
        <StatCard
          title="Open Security Alerts"
          value={kpis.open_alerts}
          subtitle={`Avg QUBO Score: ${kpis.avg_qubo_score}/100`}
          icon={RefreshCw}
          accent={kpis.open_alerts > 0 ? "amber" : "emerald"}
        />
      </div>

      {/* Charts Row 1 */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 cyber-card p-5">
          <h2 className="text-sm font-semibold text-white mb-4">
            7-Day Cyber Threat & Verification Timeline
          </h2>
          <div className="h-64">
            <Line
              data={timelineChart}
              options={{
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { labels: { color: "#cbd5e1", font: { size: 11 } } } },
                scales: {
                  x: { ticks: { color: "#94a3b8" }, grid: { color: "#1e293b" } },
                  y: { ticks: { color: "#94a3b8", stepSize: 1 }, grid: { color: "#1e293b" } },
                },
              }}
            />
          </div>
        </div>

        <div className="cyber-card p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Global Risk Distribution</h2>
          <div className="h-64">
            <Doughnut
              data={riskDoughnut}
              options={{
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                  legend: { position: "bottom", labels: { color: "#cbd5e1", font: { size: 12 } } },
                },
              }}
            />
          </div>
        </div>
      </div>

      {/* ML Model Metrics + Classical vs PQC Benchmark */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="cyber-card p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">
              ML Threat Models (Random Forest & Isolation Forest)
            </h2>
            <button onClick={handleRetrain} disabled={retraining} className="cyber-btn-secondary text-xs py-1.5">
              <RefreshCw className={`w-3.5 h-3.5 ${retraining ? "animate-spin" : ""}`} />
              {retraining ? "Retraining..." : "Retrain Models"}
            </button>
          </div>
          <div className="grid grid-cols-3 gap-3 text-xs">
            <div className="p-3 rounded-lg bg-[#070f20] border border-blue-900/50">
              <div className="text-slate-400">RF Accuracy</div>
              <div className="text-lg font-bold text-emerald-300">
                {((ml_metrics?.random_forest?.accuracy || 0) * 100).toFixed(1)}%
              </div>
            </div>
            <div className="p-3 rounded-lg bg-[#070f20] border border-blue-900/50">
              <div className="text-slate-400">RF F1 Score</div>
              <div className="text-lg font-bold text-cyan-300">
                {((ml_metrics?.random_forest?.f1_weighted || 0) * 100).toFixed(1)}%
              </div>
            </div>
            <div className="p-3 rounded-lg bg-[#070f20] border border-blue-900/50">
              <div className="text-slate-400">IF Anomaly Recall</div>
              <div className="text-lg font-bold text-indigo-300">
                {((ml_metrics?.isolation_forest?.anomaly_recall || 0) * 100).toFixed(1)}%
              </div>
            </div>
          </div>
          <div className="h-52">
            <Bar
              data={importanceBar}
              options={{
                indexAxis: "y",
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                  x: { ticks: { color: "#94a3b8" }, grid: { color: "#1e293b" } },
                  y: { ticks: { color: "#cbd5e1", font: { size: 10 } }, grid: { display: false } },
                },
              }}
            />
          </div>
        </div>

        <div className="cyber-card p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white">
            Classical (Ed25519) vs Post-Quantum (ML-DSA-65) Telemetry
          </h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            {["ML-DSA-65", "Ed25519"].map((alg) => {
              const info = algorithm_comparison[alg] || {};
              return (
                <div
                  key={alg}
                  className="p-4 rounded-xl bg-[#070f20] border border-blue-900/50 space-y-2 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <StatusBadge status={alg} />
                    <span
                      className={`text-[11px] font-semibold ${
                        info.quantum_resistant ? "text-emerald-400" : "text-amber-400"
                      }`}
                    >
                      {info.quantum_resistant ? "Quantum-Resistant" : "Classical"}
                    </span>
                  </div>
                  <div className="flex justify-between text-slate-300 pt-1">
                    <span>Signed Documents:</span>
                    <strong className="text-white">{info.signed_documents}</strong>
                  </div>
                  <div className="flex justify-between text-slate-300">
                    <span>Active Keys:</span>
                    <strong className="text-white">{info.active_keys}</strong>
                  </div>
                  <div className="flex justify-between text-slate-300">
                    <span>Avg Verify Latency:</span>
                    <strong className="text-cyan-300 font-mono">{info.avg_verify_ms} ms</strong>
                  </div>
                  <div className="flex justify-between text-slate-400 text-[11px]">
                    <span>PK / Sig Size:</span>
                    <span className="font-mono">
                      {info.public_key_bytes}B / {info.signature_bytes}B
                    </span>
                  </div>
                </div>
              );
            })}
          </div>

          {/* User Management */}
          <div className="pt-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
              User Access Control
            </h3>
            <div className="max-h-48 overflow-y-auto space-y-2">
              {users.map((u) => (
                <div
                  key={u.id}
                  className="flex items-center justify-between p-2.5 rounded-lg bg-[#070f20] border border-blue-900/40 text-xs"
                >
                  <div>
                    <div className="font-semibold text-white">
                      {u.full_name}{" "}
                      <span className="text-[10px] uppercase px-1.5 py-0.5 rounded bg-blue-500/20 text-cyan-300 ml-1">
                        {u.role}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-400">
                      {u.email} • {u.document_count} docs • {u.open_alert_count} alerts
                    </div>
                  </div>
                  <button
                    onClick={() => handleToggleUser(u)}
                    className={`px-2.5 py-1 rounded text-[11px] font-semibold border ${
                      u.is_active
                        ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300 hover:bg-rose-500/20 hover:text-rose-300"
                        : "bg-rose-500/15 border-rose-500/40 text-rose-300 hover:bg-emerald-500/20"
                    }`}
                  >
                    {u.is_active ? "Active" : "Suspended"}
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Global Verification History */}
      <div className="cyber-card p-5 overflow-x-auto">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <h2 className="text-sm font-semibold text-white">Verification & Tampering Audit History</h2>
          <select
            className="cyber-input w-44 py-1.5"
            value={verdictFilter}
            onChange={(e) => setVerdictFilter(e.target.value)}
          >
            <option value="">All Verdicts</option>
            <option value="Verified">Verified</option>
            <option value="Tampered">Tampered</option>
            <option value="Invalid Signature">Invalid Signature</option>
          </select>
        </div>
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-blue-900/50 text-slate-400 uppercase text-[11px]">
              <th className="py-2 pr-3">ID</th>
              <th className="py-2 pr-3">Document</th>
              <th className="py-2 pr-3">User</th>
              <th className="py-2 pr-3">Algorithm</th>
              <th className="py-2 pr-3">Verdict</th>
              <th className="py-2 pr-3">Risk</th>
              <th className="py-2 pr-3">Score</th>
              <th className="py-2">Latency</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-blue-900/30">
            {history.map((h) => (
              <tr key={h.id} className="hover:bg-slate-800/30">
                <td className="py-2 pr-3 font-mono text-slate-400">#{h.id}</td>
                <td className="py-2 pr-3 font-medium text-slate-200">{h.document_name}</td>
                <td className="py-2 pr-3 text-slate-400">{h.user_email}</td>
                <td className="py-2 pr-3">
                  <StatusBadge status={h.algorithm || "Unsigned"} />
                </td>
                <td className="py-2 pr-3">
                  <StatusBadge status={h.verdict} />
                </td>
                <td className="py-2 pr-3">
                  <StatusBadge status={h.risk_level} />
                </td>
                <td className="py-2 pr-3 font-mono text-cyan-300">{h.threat_score}</td>
                <td className="py-2 font-mono text-slate-400">{h.latency_ms} ms</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
