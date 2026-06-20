"use client";

import type { ScanMode, ScanState } from "@/lib/types";

const STAGES = [
  { key: "stage1", label: "URL Intelligence", sub: "DNS · WHOIS · SSL · VirusTotal · GSB · typosquat" },
  { key: "stage2", label: "Content Analysis",  sub: "Fetching page · forms · scripts · brand indicators" },
  { key: "stage3", label: "Visual Analysis",   sub: "Playwright render · OCR · template matching" },
  { key: "stage4", label: "LLM Analysis",      sub: "Claude Opus — attack type · reasoning" },
  { key: "stage5", label: "ML Ensemble",       sub: "LightGBM + XGBoost + CatBoost · SHAP" },
];

const STAGE_ORDER = ["queued", "stage1", "stage2", "stage3", "stage4", "stage5", "aggregating"];

interface Props {
  phase: ScanState["phase"];
  mode: ScanMode;
}

export function PipelineProgress({ phase, mode }: Props) {
  const currentIdx = STAGE_ORDER.indexOf(phase);

  const visibleStages = STAGES.filter((s) => {
    if (s.key === "stage3" && mode === "fast") return false;
    if (s.key === "stage4" && mode === "fast") return false;
    return true;
  });

  return (
    <div className="card space-y-3">
      <div className="flex items-center gap-2 mb-1">
        <span className="w-2 h-2 rounded-full bg-blue-400 animate-ping" />
        <span className="text-sm font-medium text-white">Scanning in progress…</span>
      </div>
      {visibleStages.map((stage, idx) => {
        const stageIdx = STAGE_ORDER.indexOf(stage.key);
        const done = currentIdx > stageIdx;
        const active = currentIdx === stageIdx;
        const pending = currentIdx < stageIdx;

        return (
          <div key={stage.key} className="flex items-start gap-3">
            <div className="mt-0.5 shrink-0">
              {done ? (
                <div className="w-5 h-5 rounded-full bg-green-400/20 flex items-center justify-center">
                  <svg className="w-3 h-3 text-green-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={3} d="M5 13l4 4L19 7" />
                  </svg>
                </div>
              ) : active ? (
                <div className="w-5 h-5 rounded-full border-2 border-blue-400 border-t-transparent animate-spin" />
              ) : (
                <div className="w-5 h-5 rounded-full border border-white/15" />
              )}
            </div>
            <div>
              <div className={`text-sm font-medium ${done ? "text-white/50" : active ? "text-white" : "text-white/20"}`}>
                {stage.label}
              </div>
              <div className={`text-xs ${active ? "text-blue-400/60" : "text-white/15"}`}>
                {stage.sub}
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}
