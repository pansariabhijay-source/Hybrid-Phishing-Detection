"use client";

import { useState } from "react";
import type { LLMResult } from "@/lib/types";

interface Props {
  llm: LLMResult;
}

const CONFIDENCE_CONFIG = {
  high:   { label: "High",   color: "text-green-400 bg-green-400/10" },
  medium: { label: "Medium", color: "text-yellow-400 bg-yellow-400/10" },
  low:    { label: "Low",    color: "text-white/30 bg-white/5" },
};

export function LLMAnalysis({ llm }: Props) {
  const [showReasoning, setShowReasoning] = useState(false);
  const cfg = CONFIDENCE_CONFIG[llm.confidence];

  return (
    <div className="card border border-amber-400/15 bg-amber-400/5">
      <div className="flex items-center gap-2 mb-4">
        <div className="w-6 h-6 rounded-full bg-amber-400/20 flex items-center justify-center">
          <svg className="w-3.5 h-3.5 text-amber-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
              d="M9.663 17h4.673M12 3v1m6.364 1.636l-.707.707M21 12h-1M4 12H3m3.343-5.657l-.707-.707m2.828 9.9a5 5 0 117.072 0l-.548.547A3.374 3.374 0 0014 18.469V19a2 2 0 11-4 0v-.531c0-.895-.356-1.754-.988-2.386l-.548-.547z" />
          </svg>
        </div>
        <h3 className="text-sm font-semibold text-white">LLM Security Analysis</h3>
        {llm.model_used && (
          <span className="ml-auto text-xs text-white/20 font-mono">{llm.model_used}</span>
        )}
      </div>

      <div className="flex flex-wrap gap-3 mb-4">
        <div className="flex items-center gap-1.5">
          <span className="text-xs text-white/40">Risk score</span>
          <span className="text-sm font-bold text-amber-400">{Math.round(llm.score)}/100</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="text-xs text-white/40">Confidence</span>
          <span className={`text-xs font-medium px-2 py-0.5 rounded-full ${cfg.color}`}>
            {cfg.label}
          </span>
        </div>
        {llm.attack_type && llm.attack_type !== "none" && (
          <div className="flex items-center gap-1.5">
            <span className="text-xs text-white/40">Attack</span>
            <span className="text-xs font-medium px-2 py-0.5 rounded-full text-red-400 bg-red-400/10">
              {llm.attack_type.replace(/_/g, " ")}
            </span>
          </div>
        )}
        {llm.targeted_brand && (
          <div className="flex items-center gap-1.5">
            <span className="text-xs text-white/40">Targeting</span>
            <span className="text-xs font-medium px-2 py-0.5 rounded-full text-orange-400 bg-orange-400/10">
              {llm.targeted_brand}
            </span>
          </div>
        )}
      </div>

      {/* Key indicators */}
      {llm.key_indicators.length > 0 && (
        <div className="space-y-1.5 mb-4">
          {llm.key_indicators.map((indicator, i) => (
            <div key={i} className="flex items-start gap-2 text-sm">
              <svg className="w-3.5 h-3.5 mt-0.5 shrink-0 text-amber-400/60" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 5l7 7-7 7" />
              </svg>
              <span className="text-white/60">{indicator}</span>
            </div>
          ))}
        </div>
      )}

      {/* Reasoning toggle */}
      {llm.reasoning && (
        <div>
          <button
            onClick={() => setShowReasoning(!showReasoning)}
            className="flex items-center gap-1.5 text-xs text-white/30 hover:text-white/60 transition-colors"
          >
            <svg
              className={`w-3 h-3 transition-transform ${showReasoning ? "rotate-90" : ""}`}
              fill="none" viewBox="0 0 24 24" stroke="currentColor"
            >
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 5l7 7-7 7" />
            </svg>
            Analyst reasoning
          </button>
          {showReasoning && (
            <div className="mt-3 p-3 rounded-xl bg-white/5 text-sm text-white/50 leading-relaxed">
              {llm.reasoning}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
