import React from "react";
import { Line } from "react-chartjs-2";
import {
  CategoryScale,
  Chart as ChartJS,
  Filler,
  Legend,
  LinearScale,
  LineElement,
  PointElement,
  Tooltip,
} from "chart.js";
import { Cpu, ShieldAlert, ShieldCheck, X } from "lucide-react";
import StatusBadge from "./StatusBadge";

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Tooltip, Legend, Filler);

export default function QuboModal({ result, onClose }) {
  if (!result) return null;

  const qubo = result.qubo_details || result.qubo || {};
  const ml = result.ml_details || result.ml || {};
  const trace = qubo.annealing_trace || [];
  const matrix = qubo.qubo_matrix || [];
  const vars = qubo.qubo_variables || [];

  const traceData = {
    labels: trace.map((_, idx) => `S${idx * 8}`),
    datasets: [
      {
        label: "QUBO Hamiltonian Energy E(x)",
        data: trace,
        borderColor: "#06b6d4",
        backgroundColor: "rgba(6, 182, 212, 0.16)",
        fill: true,
        tension: 0.3,
        pointRadius: 2.5,
      },
    ],
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
      <div className="cyber-card w-full max-w-4xl max-h-[90vh] overflow-y-auto p-6 border-cyan-500/40">
        <div className="flex items-start justify-between gap-4 border-b border-blue-900/60 pb-4">
          <div>
            <div className="flex items-center gap-3">
              {result.verdict === "Verified" ? (
                <ShieldCheck className="w-6 h-6 text-emerald-400" />
              ) : (
                <ShieldAlert className="w-6 h-6 text-rose-400" />
              )}
              <h2 className="text-lg font-bold text-white">
                Cryptographic Verification & QUBO Threat Analysis
              </h2>
            </div>
            <p className="text-xs text-slate-400 mt-1">
              SHA-256 Integrity + Digital Signature + Random Forest & Isolation Forest + Simulated Annealing QUBO
            </p>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Summary Banner */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mt-4">
          <div className="bg-[#070f20] border border-blue-900/50 rounded-lg p-3">
            <p className="text-[11px] uppercase text-slate-400">Verdict</p>
            <div className="mt-1.5">
              <StatusBadge status={result.verdict || "Analyzed"} />
            </div>
          </div>
          <div className="bg-[#070f20] border border-blue-900/50 rounded-lg p-3">
            <p className="text-[11px] uppercase text-slate-400">Risk Classification</p>
            <div className="mt-1.5">
              <StatusBadge status={result.risk_level || qubo.risk_level} />
            </div>
          </div>
          <div className="bg-[#070f20] border border-blue-900/50 rounded-lg p-3">
            <p className="text-[11px] uppercase text-slate-400">QUBO Threat Score</p>
            <p className="mt-1 text-xl font-bold text-cyan-300">
              {result.threat_score ?? qubo.threat_score} / 100
            </p>
          </div>
          <div className="bg-[#070f20] border border-blue-900/50 rounded-lg p-3">
            <p className="text-[11px] uppercase text-slate-400">Ground-State Energy</p>
            <p className="mt-1 text-xl font-bold font-mono text-indigo-300">
              {result.qubo_energy ?? qubo.qubo_energy}
            </p>
          </div>
        </div>

        {/* Hash & Signature Details */}
        {result.sha256_expected && (
          <div className="mt-4 bg-[#070f20] border border-blue-900/50 rounded-lg p-4 space-y-2 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-slate-400">
                Algorithm: <strong className="text-cyan-300">{result.algorithm}</strong> ({result.latency_ms} ms)
              </span>
              <span className="text-slate-400">
                SHA-256 Match:{" "}
                <strong className={result.hash_match ? "text-emerald-400" : "text-rose-400"}>
                  {result.hash_match ? "YES" : "NO (TAMPERED)"}
                </strong>{" "}
                | Signature:{" "}
                <strong className={result.signature_valid ? "text-emerald-400" : "text-rose-400"}>
                  {result.signature_valid ? "VALID" : "INVALID"}
                </strong>
              </span>
            </div>
            <div className="font-mono text-[11px] text-slate-300 break-all">
              <div>Expected SHA-256: {result.sha256_expected}</div>
              <div className={result.hash_match ? "text-emerald-300" : "text-rose-400"}>
                Actual SHA-256:   {result.sha256_actual}
              </div>
            </div>
          </div>
        )}

        {/* ML + Annealing Chart */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mt-4">
          <div className="bg-[#070f20] border border-blue-900/50 rounded-lg p-4">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-300 mb-3 flex items-center gap-2">
              <Cpu className="w-4 h-4" /> Machine Learning Telemetry
            </h3>
            <div className="space-y-2.5 text-xs">
              <div className="flex justify-between">
                <span className="text-slate-400">Random Forest Class</span>
                <StatusBadge status={ml.rf_predicted_class || "Safe"} />
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">RF Threat Probability</span>
                <span className="font-mono text-white">
                  {((ml.rf_threat_probability || 0) * 100).toFixed(1)}%
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Isolation Forest Anomaly Score</span>
                <span className="font-mono text-white">
                  {((ml.if_anomaly_score || 0) * 100).toFixed(1)}%{" "}
                  {ml.if_is_anomaly ? "(Anomaly)" : "(Normal)"}
                </span>
              </div>
              <div className="pt-2 border-t border-blue-900/40">
                <p className="text-[11px] text-slate-400 mb-1.5">Active QUBO Threat Indicators</p>
                <div className="flex flex-wrap gap-1.5">
                  {(qubo.active_indicators || []).length > 0 ? (
                    qubo.active_indicators.map((ind) => (
                      <span
                        key={ind}
                        className="px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/40 text-rose-300 font-mono text-[11px]"
                      >
                        {ind}
                      </span>
                    ))
                  ) : (
                    <span className="text-emerald-400 text-xs">No active threat vectors</span>
                  )}
                </div>
              </div>
              <div className="pt-2 border-t border-blue-900/40">
                <p className="text-[11px] text-slate-400 mb-1.5">QUBO-Optimized Mitigations</p>
                <div className="flex flex-wrap gap-1.5">
                  {(qubo.recommended_actions || []).map((act) => (
                    <span
                      key={act}
                      className="px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/40 text-cyan-200 font-mono text-[11px]"
                    >
                      {act}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          </div>

          <div className="bg-[#070f20] border border-blue-900/50 rounded-lg p-4">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-300 mb-2">
              Simulated Annealing Energy Convergence
            </h3>
            <div className="h-44">
              <Line
                data={traceData}
                options={{
                  responsive: true,
                  maintainAspectRatio: false,
                  plugins: { legend: { display: false } },
                  scales: {
                    x: { ticks: { color: "#94a3b8", font: { size: 10 } }, grid: { color: "#1e293b" } },
                    y: { ticks: { color: "#94a3b8", font: { size: 10 } }, grid: { color: "#1e293b" } },
                  },
                }}
              />
            </div>
          </div>
        </div>

        {/* QUBO Matrix Visualization */}
        {matrix.length > 0 && (
          <div className="mt-4 bg-[#070f20] border border-blue-900/50 rounded-lg p-4 overflow-x-auto">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-300 mb-2">
              8x8 QUBO Interaction Matrix Q (Diagonal = Local Evidence, Off-Diagonal = Threat Synergy)
            </h3>
            <table className="w-full text-[10px] font-mono text-center border-collapse">
              <thead>
                <tr>
                  <th className="p-1 text-left text-slate-400">Var</th>
                  {vars.map((v) => (
                    <th key={v} className="p-1 text-slate-400">
                      {v.slice(0, 6)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {matrix.map((row, rIdx) => (
                  <tr key={vars[rIdx] || rIdx}>
                    <td className="p-1 text-left text-slate-300 font-semibold">{vars[rIdx]}</td>
                    {row.map((val, cIdx) => {
                      const bg =
                        val < -0.5
                          ? "bg-rose-500/30 text-rose-200"
                          : val < 0
                          ? "bg-amber-500/20 text-amber-200"
                          : val > 0.3
                          ? "bg-emerald-500/15 text-emerald-300"
                          : "bg-slate-900/40 text-slate-400";
                      return (
                        <td key={cIdx} className={`p-1 border border-slate-800/70 ${bg}`}>
                          {Number(val).toFixed(2)}
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
