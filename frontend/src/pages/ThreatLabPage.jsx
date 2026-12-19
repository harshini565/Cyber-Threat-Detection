import React, { useState } from "react";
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
import { Cpu, Play, Sparkles } from "lucide-react";
import api from "../api/client";
import StatusBadge from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Tooltip, Legend, Filler);

export default function ThreatLabPage() {
  const { fetchLivePulse } = useAuth();
  const [form, setForm] = useState({
    event_type: "ACTIVITY_ANALYZED",
    failed_attempts_1h: 0,
    request_rate_per_min: 3,
    hour_of_day: 14,
    is_new_ip: false,
    hash_mismatch: false,
    signature_invalid: false,
    algorithm_type: "ML-DSA-65",
    file_size_kb: 240,
    latency_ms: 16,
    persist_event: true,
  });
  const [result, setResult] = useState(null);
  const [running, setRunning] = useState(false);

  const applyPreset = (preset) => {
    if (preset === "safe") {
      setForm({
        event_type: "VERIFICATION_PASSED",
        failed_attempts_1h: 0,
        request_rate_per_min: 2,
        hour_of_day: 11,
        is_new_ip: false,
        hash_mismatch: false,
        signature_invalid: false,
        algorithm_type: "ML-DSA-65",
        file_size_kb: 180,
        latency_ms: 14,
        persist_event: true,
      });
    } else if (preset === "suspicious") {
      setForm({
        event_type: "OFF_HOURS_IP_ANOMALY",
        failed_attempts_1h: 4,
        request_rate_per_min: 16,
        hour_of_day: 2,
        is_new_ip: true,
        hash_mismatch: false,
        signature_invalid: false,
        algorithm_type: "Ed25519",
        file_size_kb: 420,
        latency_ms: 5,
        persist_event: true,
      });
    } else {
      setForm({
        event_type: "TAMPER_AND_FORGERY_ATTACK",
        failed_attempts_1h: 8,
        request_rate_per_min: 35,
        hour_of_day: 3,
        is_new_ip: true,
        hash_mismatch: true,
        signature_invalid: true,
        algorithm_type: "Ed25519",
        file_size_kb: 1250,
        latency_ms: 9,
        persist_event: true,
      });
    }
  };

  const handleAnalyze = async (e) => {
    e.preventDefault();
    setRunning(true);
    try {
      const { data } = await api.post("/security/analyze-activity", form);
      setResult(data);
      fetchLivePulse();
    } finally {
      setRunning(false);
    }
  };

  const trace = result?.qubo?.annealing_trace || [];
  const traceData = {
    labels: trace.map((_, i) => `Step ${i * 8}`),
    datasets: [
      {
        label: "QUBO Energy E(x) = x^T Q x",
        data: trace,
        borderColor: "#06b6d4",
        backgroundColor: "rgba(6, 182, 212, 0.18)",
        fill: true,
        tension: 0.3,
      },
    ],
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">ML & Quantum-Inspired QUBO Threat Lab</h1>
          <p className="text-sm text-slate-400">
            Test Random Forest, Isolation Forest, and QUBO Simulated Annealing threat scoring on live telemetry parameters.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" onClick={() => applyPreset("safe")} className="cyber-btn-secondary text-xs">
            <Sparkles className="w-3.5 h-3.5 text-emerald-400" /> Safe Preset
          </button>
          <button
            type="button"
            onClick={() => applyPreset("suspicious")}
            className="cyber-btn-secondary text-xs"
          >
            <Sparkles className="w-3.5 h-3.5 text-amber-400" /> Suspicious Preset
          </button>
          <button type="button" onClick={() => applyPreset("high")} className="cyber-btn-secondary text-xs">
            <Sparkles className="w-3.5 h-3.5 text-rose-400" /> High Risk Attack Preset
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Form Controls */}
        <form onSubmit={handleAnalyze} className="lg:col-span-5 cyber-card p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Cpu className="w-4 h-4 text-cyan-400" /> Telemetry Signal Parameters
          </h2>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Failed Attempts (1h)</label>
              <input
                type="number"
                min={0}
                max={100}
                className="cyber-input"
                value={form.failed_attempts_1h}
                onChange={(e) => setForm({ ...form, failed_attempts_1h: Number(e.target.value) })}
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Request Rate (/min)</label>
              <input
                type="number"
                min={0.1}
                max={200}
                step="any"
                className="cyber-input"
                value={form.request_rate_per_min}
                onChange={(e) => setForm({ ...form, request_rate_per_min: Number(e.target.value) })}
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Hour of Day (0-23 UTC)</label>
              <input
                type="number"
                min={0}
                max={23}
                className="cyber-input"
                value={form.hour_of_day}
                onChange={(e) => setForm({ ...form, hour_of_day: Number(e.target.value) })}
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Signature Algorithm</label>
              <select
                className="cyber-input"
                value={form.algorithm_type}
                onChange={(e) => setForm({ ...form, algorithm_type: e.target.value })}
              >
                <option value="ML-DSA-65">ML-DSA-65 (PQC)</option>
                <option value="Ed25519">Ed25519 (Classical)</option>
                <option value="None">Unsigned</option>
              </select>
            </div>
          </div>

          <div className="space-y-2.5 pt-2 border-t border-blue-900/50 text-xs">
            <label className="flex items-center justify-between cursor-pointer">
              <span className="text-slate-300">SHA-256 Hash Mismatch (Tampered)</span>
              <input
                type="checkbox"
                checked={form.hash_mismatch}
                onChange={(e) => setForm({ ...form, hash_mismatch: e.target.checked })}
                className="w-4 h-4 accent-rose-500"
              />
            </label>
            <label className="flex items-center justify-between cursor-pointer">
              <span className="text-slate-300">Digital Signature Invalid</span>
              <input
                type="checkbox"
                checked={form.signature_invalid}
                onChange={(e) => setForm({ ...form, signature_invalid: e.target.checked })}
                className="w-4 h-4 accent-rose-500"
              />
            </label>
            <label className="flex items-center justify-between cursor-pointer">
              <span className="text-slate-300">Unrecognized / New IP Address</span>
              <input
                type="checkbox"
                checked={form.is_new_ip}
                onChange={(e) => setForm({ ...form, is_new_ip: e.target.checked })}
                className="w-4 h-4 accent-amber-500"
              />
            </label>
            <label className="flex items-center justify-between cursor-pointer">
              <span className="text-slate-300">Persist Event & Trigger Alert in PostgreSQL</span>
              <input
                type="checkbox"
                checked={form.persist_event}
                onChange={(e) => setForm({ ...form, persist_event: e.target.checked })}
                className="w-4 h-4 accent-cyan-500"
              />
            </label>
          </div>

          <button type="submit" disabled={running} className="cyber-btn-primary w-full">
            <Play className="w-4 h-4" />
            {running ? "Running ML + QUBO Solver..." : "Run ML & QUBO Threat Analysis"}
          </button>
        </form>

        {/* Results */}
        <div className="lg:col-span-7 cyber-card p-5 space-y-4">
          {!result ? (
            <div className="h-full flex flex-col items-center justify-center text-center py-12 text-slate-400">
              <Cpu className="w-10 h-10 text-cyan-500/60 mb-3" />
              <p className="text-sm font-medium text-slate-300">
                Configure telemetry signals or select a preset and click "Run ML & QUBO Threat Analysis".
              </p>
              <p className="text-xs text-slate-500 mt-1">
                Executes Random Forest + Isolation Forest + 8-qubit QUBO Simulated Annealing in real time.
              </p>
            </div>
          ) : (
            <>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="p-3 rounded-lg bg-[#070f20] border border-blue-900/50">
                  <div className="text-[11px] text-slate-400">Risk Level</div>
                  <div className="mt-1.5">
                    <StatusBadge status={result.qubo.risk_level} />
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-[#070f20] border border-blue-900/50">
                  <div className="text-[11px] text-slate-400">QUBO Score</div>
                  <div className="mt-1 text-xl font-bold text-cyan-300">
                    {result.qubo.threat_score}/100
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-[#070f20] border border-blue-900/50">
                  <div className="text-[11px] text-slate-400">RF Threat Prob</div>
                  <div className="mt-1 text-xl font-bold text-indigo-300">
                    {(result.ml.rf_threat_probability * 100).toFixed(1)}%
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-[#070f20] border border-blue-900/50">
                  <div className="text-[11px] text-slate-400">IF Anomaly</div>
                  <div className="mt-1 text-xl font-bold text-amber-300">
                    {(result.ml.if_anomaly_score * 100).toFixed(1)}%
                  </div>
                </div>
              </div>

              <div className="h-44 bg-[#070f20] border border-blue-900/50 rounded-lg p-3">
                <Line
                  data={traceData}
                  options={{
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { labels: { color: "#cbd5e1", font: { size: 11 } } } },
                    scales: {
                      x: { ticks: { color: "#94a3b8", font: { size: 10 } }, grid: { color: "#1e293b" } },
                      y: { ticks: { color: "#94a3b8", font: { size: 10 } }, grid: { color: "#1e293b" } },
                    },
                  }}
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div className="p-3 rounded-lg bg-[#070f20] border border-blue-900/50">
                  <p className="text-slate-400 mb-2 font-semibold">Active QUBO Indicators</p>
                  <div className="flex flex-wrap gap-1.5">
                    {result.qubo.active_indicators.length > 0 ? (
                      result.qubo.active_indicators.map((ind) => (
                        <span
                          key={ind}
                          className="px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/40 text-rose-300 font-mono text-[11px]"
                        >
                          {ind}
                        </span>
                      ))
                    ) : (
                      <span className="text-emerald-400">None (Safe Baseline)</span>
                    )}
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-[#070f20] border border-blue-900/50">
                  <p className="text-slate-400 mb-2 font-semibold">QUBO Defense Optimization</p>
                  <div className="flex flex-wrap gap-1.5">
                    {result.qubo.recommended_actions.map((act) => (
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
            </>
          )}
        </div>
      </div>
    </div>
  );
}
