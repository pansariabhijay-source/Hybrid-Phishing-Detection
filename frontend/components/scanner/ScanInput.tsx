"use client";

import { useState, useCallback } from "react";
import type { ScanMode } from "@/lib/types";

const SAMPLE_URLS = [
  { label: "google.com",          url: "https://www.google.com",             type: "safe"  },
  { label: "paypa1-login.xyz",    url: "http://paypa1-login-secure.xyz",     type: "phish" },
  { label: "apple-id-verify.net", url: "http://secure-apple-id-verify.net",  type: "phish" },
  { label: "github.com",          url: "https://github.com",                 type: "safe"  },
];

const MODE_INFO: Record<ScanMode, { label: string; time: string; desc: string }> = {
  fast:  { label: "Fast",  time: "~2s",  desc: "URL Intel + Transformer ML" },
  full:  { label: "Full",  time: "~8s",  desc: "All stages except LLM" },
  deep:  { label: "Deep",  time: "~20s", desc: "All 5 stages + LLM reasoning" },
};

interface Props {
  onScan: (url: string) => void;
  isLoading: boolean;
  mode: ScanMode;
  onModeChange: (mode: ScanMode) => void;
}

export function ScanInput({ onScan, isLoading, mode, onModeChange }: Props) {
  const [url, setUrl] = useState("");

  const handleSubmit = useCallback(
    (e: React.FormEvent) => {
      e.preventDefault();
      if (url.trim() && !isLoading) onScan(url.trim());
    },
    [url, isLoading, onScan]
  );

  return (
    <div className="card space-y-4">
      <form onSubmit={handleSubmit} className="space-y-3">
        <div className="relative">
          <div className="absolute left-4 top-1/2 -translate-y-1/2 pointer-events-none">
            <svg className="w-4 h-4 text-white/25" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                d="M13.828 10.172a4 4 0 00-5.656 0l-4 4a4 4 0 105.656 5.656l1.102-1.101m-.758-4.899a4 4 0 005.656 0l4-4a4 4 0 00-5.656-5.656l-1.1 1.1" />
            </svg>
          </div>
          <input
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="Paste any URL — https://suspicious-site.com"
            className="w-full h-12 pl-10 pr-4 rounded-xl text-sm font-mono text-white placeholder:text-white/20
                       border border-white/8 focus:border-blue-500/50 focus:outline-none
                       transition-colors"
            style={{ background: "rgba(255,255,255,0.04)", backdropFilter: "blur(8px)" }}
            disabled={isLoading}
            autoComplete="off"
            spellCheck={false}
          />
        </div>

        <button
          type="submit"
          disabled={isLoading || !url.trim()}
          className="w-full btn-primary h-11 flex items-center justify-center gap-2 text-sm"
        >
          {isLoading ? (
            <>
              <svg className="w-4 h-4 animate-spin" fill="none" viewBox="0 0 24 24">
                <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
              </svg>
              Analyzing…
            </>
          ) : (
            <>
              <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                  d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
              </svg>
              Analyze URL
            </>
          )}
        </button>
      </form>

      {/* Mode selector */}
      <div className="flex items-center gap-1 p-1 rounded-xl" style={{ background: "rgba(255,255,255,0.04)" }}>
        {(["fast", "full", "deep"] as ScanMode[]).map((m) => (
          <button
            key={m}
            onClick={() => onModeChange(m)}
            className={`flex-1 py-1.5 px-3 rounded-lg text-xs font-medium transition-all duration-200 ${
              mode === m
                ? "text-white shadow-sm"
                : "text-white/30 hover:text-white/60"
            }`}
            style={mode === m ? { background: "rgba(0,120,255,0.2)", border: "1px solid rgba(0,120,255,0.35)" } : {}}
          >
            {MODE_INFO[m].label}
            <span className="ml-1 opacity-50">{MODE_INFO[m].time}</span>
          </button>
        ))}
      </div>
      <p className="text-xs text-white/25 text-center">{MODE_INFO[mode].desc}</p>

      {/* Sample URLs */}
      <div className="flex items-center gap-2 flex-wrap pt-1">
        <span className="text-xs text-white/20">Try:</span>
        {SAMPLE_URLS.map((s) => (
          <button
            key={s.url}
            onClick={() => setUrl(s.url)}
            className={`px-2 py-0.5 rounded-lg text-xs font-mono border transition-colors ${
              s.type === "safe"
                ? "border-green-500/20 text-green-400/60 hover:text-green-400 hover:border-green-500/40"
                : "border-red-500/20 text-red-400/60 hover:text-red-400 hover:border-red-500/40"
            }`}
          >
            {s.label}
          </button>
        ))}
      </div>
    </div>
  );
}
