import React from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Lock,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";

const STYLES = {
  Safe: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  Verified: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  Resolved: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  Signed: "bg-blue-500/15 text-blue-300 border-blue-500/40",
  Suspicious: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  Acknowledged: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  Medium: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  "High Risk": "bg-rose-500/15 text-rose-300 border-rose-500/40",
  Tampered: "bg-rose-500/20 text-rose-300 border-rose-500/50",
  "Invalid Signature": "bg-rose-500/20 text-rose-300 border-rose-500/50",
  Critical: "bg-rose-600/25 text-rose-200 border-rose-500/60",
  High: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  Open: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  Unsigned: "bg-slate-700/40 text-slate-300 border-slate-600/60",
  "ML-DSA-65": "bg-cyan-500/15 text-cyan-300 border-cyan-500/40",
  Ed25519: "bg-indigo-500/15 text-indigo-300 border-indigo-500/40",
  Low: "bg-sky-500/15 text-sky-300 border-sky-500/40",
};

export default function StatusBadge({ status, className = "" }) {
  const style = STYLES[status] || "bg-slate-700/40 text-slate-300 border-slate-600/50";

  const renderIcon = () => {
    if (status === "Safe" || status === "Verified" || status === "Resolved") {
      return <CheckCircle2 className="w-3.5 h-3.5" />;
    }
    if (status === "Suspicious" || status === "Acknowledged" || status === "Medium") {
      return <AlertTriangle className="w-3.5 h-3.5" />;
    }
    if (
      status === "High Risk" ||
      status === "Tampered" ||
      status === "Invalid Signature" ||
      status === "Critical" ||
      status === "High"
    ) {
      return <ShieldAlert className="w-3.5 h-3.5" />;
    }
    if (status === "ML-DSA-65") return <Cpu className="w-3.5 h-3.5" />;
    if (status === "Ed25519") return <Lock className="w-3.5 h-3.5" />;
    if (status === "Signed") return <ShieldCheck className="w-3.5 h-3.5" />;
    if (status === "Open") return <XCircle className="w-3.5 h-3.5" />;
    return null;
  };

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${style} ${className}`}
    >
      {renderIcon()}
      {status}
    </span>
  );
}
