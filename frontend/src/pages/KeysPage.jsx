import React, { useCallback, useEffect, useState } from "react";
import { Ban, CheckCircle2, Cpu, KeyRound, Lock, Plus, ShieldCheck } from "lucide-react";
import api from "../api/client";
import StatusBadge from "../components/StatusBadge";

export default function KeysPage() {
  const [keys, setKeys] = useState([]);
  const [algorithm, setAlgorithm] = useState("ML-DSA-65");
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);

  const loadKeys = useCallback(async () => {
    try {
      const { data } = await api.get("/keys");
      setKeys(data);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    loadKeys();
  }, [loadKeys]);

  const handleGenerate = async (e) => {
    e.preventDefault();
    if (!label.trim()) return;
    setBusy(true);
    setMsg(null);
    try {
      await api.post("/keys/generate", { algorithm, label });
      setLabel("");
      setMsg({
        type: "success",
        text: `Generated ${algorithm} keypair. Private key encrypted at rest using AES-256-GCM.`,
      });
      await loadKeys();
    } catch (err) {
      setMsg({ type: "error", text: err.response?.data?.detail || "Key generation failed." });
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async (id) => {
    try {
      await api.post(`/keys/${id}/revoke`);
      setMsg({ type: "success", text: `Key #${id} revoked.` });
      await loadKeys();
    } catch (err) {
      setMsg({ type: "error", text: err.response?.data?.detail || "Revocation failed." });
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Cryptographic Key Vault (Classical & Post-Quantum)</h1>
        <p className="text-sm text-slate-400">
          Generate Ed25519 and NIST FIPS 204 ML-DSA-65 keypairs. Private keys are AES-256-GCM wrapped on the server and never exposed to the frontend.
        </p>
      </div>

      {/* Security Guarantee Banner */}
      <div className="cyber-card p-4 border-cyan-500/30 bg-gradient-to-r from-cyan-950/30 to-blue-950/30 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-lg bg-cyan-500/20 text-cyan-300">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">Zero-Exposure Private Key Custody</h3>
            <p className="text-xs text-slate-400">
              Private keys are encrypted with HKDF-SHA256 + AES-256-GCM before PostgreSQL persistence and decrypted only transiently during signing.
            </p>
          </div>
        </div>
        <div className="flex gap-3 text-xs font-mono">
          <div className="px-3 py-1.5 rounded bg-[#070f20] border border-blue-900/60 text-cyan-300">
            ML-DSA-65: 1,952 B PK / 3,309 B Sig
          </div>
          <div className="px-3 py-1.5 rounded bg-[#070f20] border border-blue-900/60 text-indigo-300">
            Ed25519: 32 B PK / 64 B Sig
          </div>
        </div>
      </div>

      {/* Generate Key Form */}
      <form onSubmit={handleGenerate} className="cyber-card p-5 grid grid-cols-1 md:grid-cols-4 gap-4 items-end">
        <div>
          <label className="block text-xs font-semibold text-slate-300 mb-1.5">Algorithm</label>
          <select
            className="cyber-input"
            value={algorithm}
            onChange={(e) => setAlgorithm(e.target.value)}
          >
            <option value="ML-DSA-65">ML-DSA-65 (NIST FIPS 204 PQC)</option>
            <option value="Ed25519">Ed25519 (Classical Curve25519)</option>
          </select>
        </div>
        <div className="md:col-span-2">
          <label className="block text-xs font-semibold text-slate-300 mb-1.5">Key Label</label>
          <input
            type="text"
            required
            minLength={2}
            className="cyber-input"
            placeholder="e.g., Q4 Legal Signing Key"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
          />
        </div>
        <button type="submit" disabled={busy} className="cyber-btn-primary">
          <Plus className="w-4 h-4" />
          {busy ? "Generating..." : "Generate Keypair"}
        </button>
      </form>

      {msg && (
        <div
          className={`p-3 rounded-lg border text-xs flex items-center gap-2 ${
            msg.type === "error"
              ? "bg-rose-500/15 border-rose-500/40 text-rose-200"
              : "bg-emerald-500/15 border-emerald-500/40 text-emerald-200"
          }`}
        >
          <CheckCircle2 className="w-4 h-4" />
          <span>{msg.text}</span>
        </div>
      )}

      {/* Key Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {keys.map((k) => (
          <div key={k.id} className="cyber-card p-5 space-y-3">
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <div className="p-2 rounded-lg bg-blue-500/15 text-cyan-300">
                  {k.algorithm === "ML-DSA-65" ? <Cpu className="w-4 h-4" /> : <Lock className="w-4 h-4" />}
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-white">{k.label}</h3>
                  <p className="text-[11px] text-slate-400">
                    Public Key Size: {k.public_key_size_bytes} bytes
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <StatusBadge status={k.algorithm} />
                <StatusBadge status={k.is_active ? "Safe" : "Tampered"} className={!k.is_active ? "opacity-75" : ""} />
              </div>
            </div>

            <div className="bg-[#070f20] border border-blue-900/50 rounded-lg p-3 space-y-1.5 font-mono text-[11px]">
              <div className="text-slate-400">
                SHA-256 Fingerprint:{" "}
                <span className="text-cyan-300 break-all">{k.key_fingerprint}</span>
              </div>
              <div className="text-slate-400">
                Public Key (Base64):{" "}
                <span className="text-slate-300 break-all">
                  {k.public_key_b64.slice(0, 64)}...
                </span>
              </div>
              <div className="text-emerald-400 flex items-center gap-1 pt-1">
                <KeyRound className="w-3 h-3" /> Private Key: Encrypted at rest (Server-only AES-256-GCM)
              </div>
            </div>

            <div className="flex items-center justify-between text-xs text-slate-400 pt-1">
              <span>Status: {k.is_active ? "Active" : "Revoked"}</span>
              {k.is_active && (
                <button
                  onClick={() => handleRevoke(k.id)}
                  className="px-2.5 py-1 rounded bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/40 text-rose-300 flex items-center gap-1"
                >
                  <Ban className="w-3.5 h-3.5" /> Revoke Key
                </button>
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
