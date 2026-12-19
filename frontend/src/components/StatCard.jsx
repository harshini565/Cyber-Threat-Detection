import React from "react";

const ACCENTS = {
  blue: "from-blue-500/20 to-cyan-500/5 border-blue-500/30 text-blue-400",
  cyan: "from-cyan-500/20 to-teal-500/5 border-cyan-500/30 text-cyan-400",
  emerald: "from-emerald-500/20 to-teal-500/5 border-emerald-500/30 text-emerald-400",
  amber: "from-amber-500/20 to-orange-500/5 border-amber-500/30 text-amber-400",
  rose: "from-rose-500/20 to-red-500/5 border-rose-500/30 text-rose-400",
  indigo: "from-indigo-500/20 to-purple-500/5 border-indigo-500/30 text-indigo-400",
};

export default function StatCard({ title, value, subtitle, icon: Icon, accent = "blue" }) {
  const accentStyle = ACCENTS[accent] || ACCENTS.blue;
  return (
    <div className="cyber-card p-5 relative overflow-hidden hover:border-blue-600/60 transition">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">{title}</p>
          <p className="mt-2 text-2xl font-bold text-white tracking-tight">{value}</p>
          {subtitle && <p className="mt-1.5 text-xs text-slate-400">{subtitle}</p>}
        </div>
        {Icon && (
          <div className={`p-3 rounded-xl bg-gradient-to-br border ${accentStyle}`}>
            <Icon className="w-5 h-5" />
          </div>
        )}
      </div>
    </div>
  );
}
