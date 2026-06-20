"use client";

import { useEffect, useState } from "react";
import { getHistory } from "@/lib/api";
import type { ScanSummary } from "@/lib/types";

interface Props {
  onSelect: (url: string) => void;
  currentScanId?: string;
}

const VERDICT_DOT: Record<string, string> = {
  PHISHING:              "bg-red-500",
  LIKELY_PHISHING:       "bg-orange-500",
  SUSPICIOUS:            "bg-yellow-500",
  LOW_RISK:              "bg-blue-400",
  SAFE:                  "bg-green-500",
};

function ago(iso: string): string {
  const diff = Date.now() - new Date(iso).getTime();
  const m = Math.floor(diff / 60_000);
  if (m < 1) return "just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

export function HistorySidebar({ onSelect, currentScanId }: Props) {
  const [items, setItems] = useState<ScanSummary[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getHistory(1, 20)
      .then((res) => setItems(res.items))
      .catch(() => setItems([]))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="space-y-2">
        {[...Array(4)].map((_, i) => (
          <div key={i} className="h-12 rounded-xl bg-white/5 animate-pulse" />
        ))}
      </div>
    );
  }

  if (items.length === 0) {
    return (
      <div className="text-xs text-white/20 text-center py-4">
        No scan history yet.
      </div>
    );
  }

  return (
    <div className="space-y-1">
      <div className="text-xs text-white/30 font-medium mb-3 uppercase tracking-wider">
        Recent Scans
      </div>
      {items.map((item) => (
        <button
          key={item.scan_id}
          onClick={() => onSelect(item.url)}
          className={`w-full text-left px-3 py-2.5 rounded-xl hover:bg-white/5 transition-colors group ${
            item.scan_id === currentScanId ? "bg-white/5 ring-1 ring-white/10" : ""
          }`}
        >
          <div className="flex items-center gap-2">
            <div
              className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                VERDICT_DOT[item.verdict] ?? "bg-white/20"
              }`}
            />
            <span className="text-xs font-mono text-white/60 group-hover:text-white/80 transition-colors truncate flex-1">
              {item.url.replace(/^https?:\/\//, "")}
            </span>
            <span className="text-xs text-white/20 shrink-0">
              {Math.round(item.risk_score)}
            </span>
          </div>
          <div className="flex items-center gap-2 mt-0.5 ml-3.5">
            <span
              className={`text-xs ${
                item.verdict === "PHISHING"        ? "text-red-400/70"    :
                item.verdict === "LIKELY_PHISHING" ? "text-orange-400/70" :
                item.verdict === "SUSPICIOUS"      ? "text-yellow-400/70" :
                item.verdict === "SAFE"            ? "text-green-400/70"  :
                "text-white/20"
              }`}
            >
              {item.verdict.replace(/_/g, " ")}
            </span>
            <span className="text-xs text-white/20">{ago(item.timestamp)}</span>
          </div>
        </button>
      ))}
    </div>
  );
}
