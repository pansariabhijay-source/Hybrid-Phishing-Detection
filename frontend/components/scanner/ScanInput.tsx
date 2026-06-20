"use client";

import { useState, useCallback } from "react";
import type { ScanMode } from "@/lib/types";

const SAMPLE_URLS = [
  { label: "google.com", url: "https://www.google.com", type: "safe" },
  { label: "paypa1-login.xyz", url: "http://paypa1-login-secure.xyz", type: "phish" },
  { label: "microsofft.com", url: "http://microsofft-login.com/verify", type: "phish" },
  { label: "github.com", url: "https://github.com", type: "safe" },
];

interface Props {
  onScan: (url: string) => void;
  isLoading: boolean;
  mode: ScanMode;
  onModeChange: (mode: ScanMode) => void;
}

const MODE_INFO: Record<ScanMode, { label: string; time: string; stages: string }> = {
  fast:  { label: "Fast",  time: "~2s",   stages: "URL intel + ML" },
  full:  { label: "Full",  time: "~8s",   stages: "All stages except LLM" },
  deep:  { label: "Deep",  time: "~20s",  stages: "All stages + LLM analysis" },
};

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
      <form onSubmit={handleSubmit}>
        <div className="flex gap-2">
          <div className="flex-1 relative">
            <div className="absolute left-3 top-1/2 -translate-y-1/2">
              <svg className="w-4 h-4 text-white/30" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                  d="M13.828 10.172a4 4 0 00-5.656 0l-4 4a4 4 0 105.656 5.656l1.102-1.101m-.758-4.899a4 4 0 005.656 0l4-4a4 4 0 00-5.656-5.656l-1.1 1.1" />
              </svg>
            </div>
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com or paste any suspicious URL…"
              className="w-full h-11 pl-9 pr-4 rounded-xl bg-white/5 border border-white/10
                         text-white placeholder:text-white/20 text-sm
                         focus:outline-none focus:border-blue-400/50 focus:bg-white/8
                         transition-colors font-mono"
              disabled={isLoading}
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <button
            type="submit"
            disabled={isLoading || !url.trim()}
            className="h-11 px-5 rounded-xl bg-blue-500 hover:bg-blue-400 disabled:opacity-40
                       text-white font-medium text-sm transition-colors flex items-center gap-2
                       whitespace-nowrap"
          >
            {isLoading ? (
              <>
                <svg className="w-4 h-4 animate-spin" fill="none" viewBox="0 0 24 24">
                  <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"/>
                  <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"/>
                </svg>
                Scanning…
              </>
            ) : (
              <>
                <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                    d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
                </svg>
                Analyze
              </>
            )}
          </button>
        </div>
      </form>

      {/* Mode selector */}
      <div className="flex items-center gap-2">
        <span className="text-xs text-white/30 shrink-0">Mode:</span>
        {(["fast", "full", "deep"] as ScanMode[]).map((m) => (
          <button
            key={m}
            onClick={() => onModeChange(m)}
            className={`px-3 py-1 rounded-lg text-xs font-medium transition-colors ${
              mode === m
                ? "bg-blue-500/20 text-blue-400 border border-blue-400/30"
                : "text-white/30 hover:text-white/60 border border-transparent"
            }`}
          >
            {MODE_INFO[m].label}
            <span className="ml-1 text-white/20">{MODE_INFO[m].time}</span>
          </button>
        ))}
        <span className="ml-auto text-xs text-white/20">{MODE_INFO[mode].stages}</span>
      </div>

      {/* Sample URLs */}
      <div className="flex items-center gap-2 flex-wrap">
        <span className="text-xs text-white/30 shrink-0">Try:</span>
        {SAMPLE_URLS.map((s) => (
          <button
            key={s.url}
            onClick={() => { setUrl(s.url); }}
            className={`px-2 py-0.5 rounded text-xs font-mono border transition-colors ${
              s.type === "safe"
                ? "border-green-400/20 text-green-400/70 hover:text-green-400 hover:border-green-400/40"
                : "border-red-400/20 text-red-400/70 hover:text-red-400 hover:border-red-400/40"
            }`}
          >
            {s.label}
          </button>
        ))}
      </div>
    </div>
  );
}
