"use client";

import type { IOC } from "@/lib/types";

interface Props {
  iocs: IOC[];
}

const TYPE_CONFIG: Record<string, { label: string; color: string }> = {
  ip:        { label: "IP",        color: "text-purple-400 bg-purple-400/10" },
  domain:    { label: "Domain",    color: "text-blue-400 bg-blue-400/10" },
  url:       { label: "URL",       color: "text-orange-400 bg-orange-400/10" },
  email:     { label: "Email",     color: "text-pink-400 bg-pink-400/10" },
  hash:      { label: "Hash",      color: "text-yellow-400 bg-yellow-400/10" },
  asn:       { label: "ASN",       color: "text-cyan-400 bg-cyan-400/10" },
};

const SEVERITY_DOT: Record<string, string> = {
  critical: "bg-red-500",
  high:     "bg-orange-500",
  medium:   "bg-yellow-500",
  low:      "bg-white/20",
};

export function IOCPanel({ iocs }: Props) {
  if (iocs.length === 0) {
    return (
      <div className="card border border-white/5">
        <div className="flex items-center gap-2 mb-2">
          <div className="w-6 h-6 rounded-full bg-white/5 flex items-center justify-center">
            <svg className="w-3.5 h-3.5 text-white/30" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
            </svg>
          </div>
          <h3 className="text-sm font-semibold text-white/40">Indicators of Compromise</h3>
        </div>
        <p className="text-xs text-white/20 ml-8">No IOCs detected.</p>
      </div>
    );
  }

  const bySeverity = [...iocs].sort((a, b) => {
    const order = ["critical", "high", "medium", "low"];
    return order.indexOf(a.severity) - order.indexOf(b.severity);
  });

  return (
    <div className="card border border-white/5">
      <div className="flex items-center gap-2 mb-4">
        <div className="w-6 h-6 rounded-full bg-red-400/20 flex items-center justify-center">
          <svg className="w-3.5 h-3.5 text-red-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
              d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
          </svg>
        </div>
        <h3 className="text-sm font-semibold text-white">Indicators of Compromise</h3>
        <span className="ml-auto text-xs text-white/20">{iocs.length} IOC{iocs.length !== 1 ? "s" : ""}</span>
      </div>

      <div className="space-y-2">
        {bySeverity.map((ioc, i) => {
          const typeCfg = TYPE_CONFIG[ioc.type] ?? { label: ioc.type.toUpperCase(), color: "text-white/40 bg-white/5" };
          return (
            <div key={i} className="flex items-start gap-3 p-2.5 rounded-xl bg-white/3 border border-white/5">
              <div className={`w-2 h-2 rounded-full mt-1.5 shrink-0 ${SEVERITY_DOT[ioc.severity] ?? "bg-white/20"}`} />
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 mb-0.5">
                  <span className={`text-xs font-medium px-1.5 py-0.5 rounded ${typeCfg.color}`}>
                    {typeCfg.label}
                  </span>
                  <code className="text-xs font-mono text-white/70 truncate">{ioc.value}</code>
                </div>
                {ioc.context && (
                  <p className="text-xs text-white/30">{ioc.context}</p>
                )}
              </div>
              <span className={`text-xs shrink-0 ${
                ioc.severity === "critical" ? "text-red-400" :
                ioc.severity === "high"     ? "text-orange-400" :
                ioc.severity === "medium"   ? "text-yellow-400" :
                "text-white/20"
              }`}>
                {ioc.severity}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
