import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileText,
  FileUp,
  Lock,
  PenTool,
  ShieldCheck,
  ShieldX,
  Trash2,
  Unlock,
} from "lucide-react";
import api from "../api/client";
import QuboModal from "../components/QuboModal";
import StatusBadge from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";

export default function DocumentsPage() {
  const { user, fetchLivePulse } = useAuth();
  const [docs, setDocs] = useState([]);
  const [keys, setKeys] = useState([]);
  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [busyDocId, setBusyDocId] = useState(null);
  const [selectedAlg, setSelectedAlg] = useState("ML-DSA-65");
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [modalResult, setModalResult] = useState(null);
  const [feedback, setFeedback] = useState(null);
  const [verifyTargetId, setVerifyTargetId] = useState(null);
  const fileInputRef = useRef(null);
  const verifyFileInputRef = useRef(null);

  const loadAll = useCallback(async () => {
    try {
      const scope = user?.role === "admin" ? "all" : "mine";
      const [docsRes, keysRes] = await Promise.all([
        api.get(`/documents?scope=${scope}`),
        api.get("/keys"),
      ]);
      setDocs(docsRes.data);
      setKeys(keysRes.data.filter((k) => k.is_active));
    } catch (err) {
      setFeedback({ type: "error", msg: "Failed to load documents." });
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    setFeedback(null);
    const formData = new FormData();
    formData.append("file", file);
    try {
      await api.post("/documents/upload", formData, {
        headers: { "Content-Type": "multipart/form-data" },
      });
      setFeedback({ type: "success", msg: `Uploaded '${file.name}' and computed SHA-256 baseline.` });
      await loadAll();
      fetchLivePulse();
    } catch (err) {
      setFeedback({ type: "error", msg: err.response?.data?.detail || "PDF upload failed." });
    } finally {
      setUploading(false);
      e.target.value = "";
    }
  };

  const handleSign = async (docId) => {
    setBusyDocId(docId);
    setFeedback(null);
    try {
      const payload = { algorithm: selectedAlg };
      if (selectedKeyId) {
        payload.key_pair_id = Number(selectedKeyId);
      }
      await api.post(`/documents/${docId}/sign`, payload);
      setFeedback({
        type: "success",
        msg: `Document #${docId} cryptographically signed using ${selectedAlg}.`,
      });
      await loadAll();
      fetchLivePulse();
    } catch (err) {
      setFeedback({ type: "error", msg: err.response?.data?.detail || "Signing failed." });
    } finally {
      setBusyDocId(null);
    }
  };

  const handleVerifyStored = async (docId) => {
    setBusyDocId(docId);
    setFeedback(null);
    try {
      const { data } = await api.post(`/documents/${docId}/verify`);
      setModalResult(data);
      await loadAll();
      fetchLivePulse();
    } catch (err) {
      setFeedback({ type: "error", msg: err.response?.data?.detail || "Verification failed." });
    } finally {
      setBusyDocId(null);
    }
  };

  const handleVerifyCopyClick = (docId) => {
    setVerifyTargetId(docId);
    verifyFileInputRef.current?.click();
  };

  const handleVerifyCopyUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file || !verifyTargetId) return;
    setBusyDocId(verifyTargetId);
    setFeedback(null);
    const formData = new FormData();
    formData.append("file", file);
    try {
      const { data } = await api.post(`/documents/${verifyTargetId}/verify`, formData, {
        headers: { "Content-Type": "multipart/form-data" },
      });
      setModalResult(data);
      await loadAll();
      fetchLivePulse();
    } catch (err) {
      setFeedback({ type: "error", msg: err.response?.data?.detail || "External copy verification failed." });
    } finally {
      setBusyDocId(null);
      setVerifyTargetId(null);
      e.target.value = "";
    }
  };

  const handleSimulateTamper = async (docId) => {
    setBusyDocId(docId);
    setFeedback(null);
    try {
      const { data } = await api.post(`/documents/${docId}/simulate-tamper`);
      setModalResult(data);
      await loadAll();
      fetchLivePulse();
    } catch (err) {
      setFeedback({ type: "error", msg: err.response?.data?.detail || "Tamper simulation failed." });
    } finally {
      setBusyDocId(null);
    }
  };

  const handleDownload = async (doc) => {
    try {
      const res = await api.get(`/documents/${doc.id}/download`, { responseType: "blob" });
      const url = window.URL.createObjectURL(new Blob([res.data], { type: "application/pdf" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = doc.original_filename;
      a.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setFeedback({ type: "error", msg: "Failed to download PDF." });
    }
  };

  const handleUnlock = async (docId) => {
    try {
      await api.post(`/documents/${docId}/unlock`);
      setFeedback({ type: "success", msg: `Document #${docId} unlocked by Admin.` });
      await loadAll();
    } catch (err) {
      setFeedback({ type: "error", msg: err.response?.data?.detail || "Unlock failed." });
    }
  };

  const handleDelete = async (docId) => {
    try {
      await api.delete(`/documents/${docId}`);
      setFeedback({ type: "success", msg: `Document #${docId} removed.` });
      await loadAll();
    } catch (err) {
      setFeedback({ type: "error", msg: err.response?.data?.detail || "Delete failed." });
    }
  };

  const filteredKeys = keys.filter((k) => k.algorithm === selectedAlg);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">PDF Document Signing & Tamper Detection</h1>
          <p className="text-sm text-slate-400">
            Upload PDFs, sign with NIST ML-DSA-65 or Ed25519, verify SHA-256 digests, and test tamper detection.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <input
            ref={fileInputRef}
            type="file"
            accept=".pdf,application/pdf"
            className="hidden"
            onChange={handleUpload}
          />
          <input
            ref={verifyFileInputRef}
            type="file"
            accept=".pdf,application/pdf"
            className="hidden"
            onChange={handleVerifyCopyUpload}
          />
          <button
            onClick={() => fileInputRef.current?.click()}
            disabled={uploading}
            className="cyber-btn-primary"
          >
            <FileUp className="w-4 h-4" />
            {uploading ? "Uploading & Hashing..." : "Upload PDF Document"}
          </button>
        </div>
      </div>

      {/* Signing Profile Bar */}
      <div className="cyber-card p-4 flex flex-wrap items-center gap-4">
        <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300">
          <PenTool className="w-4 h-4" /> Signing Configuration:
        </div>
        <div className="flex items-center gap-2">
          <label className="text-xs text-slate-400">Algorithm:</label>
          <select
            className="cyber-input py-1.5 w-44"
            value={selectedAlg}
            onChange={(e) => {
              setSelectedAlg(e.target.value);
              setSelectedKeyId("");
            }}
          >
            <option value="ML-DSA-65">ML-DSA-65 (Post-Quantum)</option>
            <option value="Ed25519">Ed25519 (Classical)</option>
          </select>
        </div>
        <div className="flex items-center gap-2">
          <label className="text-xs text-slate-400">Signing Key:</label>
          <select
            className="cyber-input py-1.5 w-64"
            value={selectedKeyId}
            onChange={(e) => setSelectedKeyId(e.target.value)}
          >
            <option value="">Auto-select / Auto-provision {selectedAlg} key</option>
            {filteredKeys.map((k) => (
              <option key={k.id} value={k.id}>
                {k.label} ({k.key_fingerprint.slice(0, 10)}...)
              </option>
            ))}
          </select>
        </div>
      </div>

      {feedback && (
        <div
          className={`p-3.5 rounded-lg border text-xs flex items-center gap-2 ${
            feedback.type === "error"
              ? "bg-rose-500/15 border-rose-500/40 text-rose-200"
              : "bg-emerald-500/15 border-emerald-500/40 text-emerald-200"
          }`}
        >
          {feedback.type === "error" ? (
            <AlertTriangle className="w-4 h-4 shrink-0" />
          ) : (
            <CheckCircle2 className="w-4 h-4 shrink-0" />
          )}
          <span>{feedback.msg}</span>
        </div>
      )}

      {/* Documents List */}
      <div className="cyber-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#071022] border-b border-blue-900/50 text-slate-400 uppercase text-[11px]">
              <tr>
                <th className="p-4">Document</th>
                <th className="p-4">SHA-256 Digest</th>
                <th className="p-4">Signature</th>
                <th className="p-4">Status</th>
                <th className="p-4">QUBO Risk</th>
                <th className="p-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-blue-900/30">
              {loading ? (
                <tr>
                  <td colSpan={6} className="p-8 text-center text-slate-400">
                    Loading documents...
                  </td>
                </tr>
              ) : docs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="p-8 text-center text-slate-500">
                    No PDF documents found. Click "Upload PDF Document" to get started.
                  </td>
                </tr>
              ) : (
                docs.map((doc) => {
                  const busy = busyDocId === doc.id;
                  return (
                    <tr key={doc.id} className="hover:bg-slate-800/30 transition">
                      <td className="p-4">
                        <div className="flex items-center gap-2.5">
                          <FileText className="w-4 h-4 text-cyan-400 shrink-0" />
                          <div>
                            <div className="font-semibold text-white flex items-center gap-1.5">
                              {doc.original_filename}
                              {doc.is_locked && (
                                <Lock className="w-3.5 h-3.5 text-rose-400" title="Quarantined / Locked" />
                              )}
                            </div>
                            <div className="text-[11px] text-slate-400">
                              {(doc.file_size_bytes / 1024).toFixed(1)} KB • {doc.page_count} page(s)
                              {doc.owner_name ? ` • ${doc.owner_name}` : ""}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td className="p-4 font-mono text-[11px] text-slate-300">
                        <div>Base: {doc.baseline_sha256_hash.slice(0, 14)}...</div>
                        {doc.sha256_hash !== doc.baseline_sha256_hash && (
                          <div className="text-rose-400">Now: {doc.sha256_hash.slice(0, 14)}...</div>
                        )}
                      </td>
                      <td className="p-4">
                        {doc.signature_algorithm ? (
                          <div className="space-y-1">
                            <StatusBadge status={doc.signature_algorithm} />
                            <div className="font-mono text-[10px] text-slate-400">
                              {doc.signature_preview}
                            </div>
                          </div>
                        ) : (
                          <span className="text-slate-500">Not signed</span>
                        )}
                      </td>
                      <td className="p-4">
                        <StatusBadge status={doc.status} />
                      </td>
                      <td className="p-4">
                        <div className="flex items-center gap-2">
                          <StatusBadge status={doc.risk_level} />
                          <span className="font-mono text-cyan-300">{doc.threat_score}</span>
                        </div>
                      </td>
                      <td className="p-4">
                        <div className="flex items-center justify-end gap-1.5 flex-wrap">
                          {!doc.is_locked && (
                            <button
                              disabled={busy}
                              onClick={() => handleSign(doc.id)}
                              className="px-2.5 py-1.5 rounded bg-blue-600/25 hover:bg-blue-600/40 border border-blue-500/40 text-blue-200 font-medium flex items-center gap-1"
                              title={`Sign with ${selectedAlg}`}
                            >
                              <PenTool className="w-3.5 h-3.5" /> Sign
                            </button>
                          )}
                          {(doc.signature_preview || doc.signature_algorithm) && (
                            <>
                              <button
                                disabled={busy}
                                onClick={() => handleVerifyStored(doc.id)}
                                className="px-2.5 py-1.5 rounded bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-500/40 text-emerald-200 font-medium flex items-center gap-1"
                                title="Verify stored PDF integrity & signature"
                              >
                                <ShieldCheck className="w-3.5 h-3.5" /> Verify
                              </button>
                              <button
                                disabled={busy}
                                onClick={() => handleVerifyCopyClick(doc.id)}
                                className="px-2.5 py-1.5 rounded bg-cyan-600/20 hover:bg-cyan-600/35 border border-cyan-500/40 text-cyan-200 font-medium"
                                title="Upload an external PDF copy to test against this signature"
                              >
                                Verify Copy
                              </button>
                              <button
                                disabled={busy}
                                onClick={() => handleSimulateTamper(doc.id)}
                                className="px-2.5 py-1.5 rounded bg-rose-600/20 hover:bg-rose-600/35 border border-rose-500/40 text-rose-200 font-medium flex items-center gap-1"
                                title="Inject unauthorized byte change and run detection"
                              >
                                <ShieldX className="w-3.5 h-3.5" /> Tamper Test
                              </button>
                            </>
                          )}
                          {doc.is_locked && user?.role === "admin" && (
                            <button
                              onClick={() => handleUnlock(doc.id)}
                              className="px-2 py-1.5 rounded bg-amber-600/20 hover:bg-amber-600/35 border border-amber-500/40 text-amber-200"
                              title="Admin Unlock"
                            >
                              <Unlock className="w-3.5 h-3.5" />
                            </button>
                          )}
                          <button
                            onClick={() => handleDownload(doc)}
                            className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300"
                            title="Download PDF"
                          >
                            <Download className="w-3.5 h-3.5" />
                          </button>
                          <button
                            onClick={() => handleDelete(doc.id)}
                            className="p-1.5 rounded bg-slate-800 hover:bg-rose-900/60 text-slate-400 hover:text-rose-300"
                            title="Delete Document"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      <QuboModal result={modalResult} onClose={() => setModalResult(null)} />
    </div>
  );
}
