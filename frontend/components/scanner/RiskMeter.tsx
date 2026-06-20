"use client";

import type { ScanResult, Verdict } from "@/lib/types";

const VERDICT_CONFIG: Record<Verdict, { label: string; color: string; bg: string; glow: string }> = {
  SAFE:            { label: "SAFE",            color: "#00e676", bg: "rgba(0,230,118,0.12)", glow: "rgba(0,230,118,0.3)" },
  LOW_RISK:        { label: "LOW RISK",        color: "#00ccaa", bg: "rgba(0,204,170,0.12)", glow: "rgba(0,204,170,0.3)" },
  SUSPICIOUS:      { label: "SUSPICIOUS",      color: "#ffcc00", bg: "rgba(255,204,0,0.12)", glow: "rgba(255,204,0,0.3)" },
  LIKELY_PHISHING: { label: "LIKELY PHISHING", color: "#ff7700", bg: "rgba(255,119,0,0.12)", glow: "rgba(255,119,0,0.3)" },
  PHISHING:        { label: "PHISHING",        color: "#ff2244", bg: "rgba(255,34,68,0.12)",  glow: "rgba(255,34,68,0.3)" },
};

function ScoreArc({ score }: { score: number }) {
  const r = 70;
  const circumference = Math.PI * r;
  const progress = Math.min(Math.max(score / 100, 0), 1);
  const dashOffset = circumference * (1 - progress);

  const color =
    score < 20 ? "#00e676" :
    score < 40 ? "#00ccaa" :
    score < 60 ? "#ffcc00" :
    score < 75 ? "#ff7700" : "#ff2244";

  return (
    <svg className="w-40 h-20" viewBox="0 0 160 80">
      {/* Track */}
      <path
        d="M 10 75 A 70 70 0 0 1 150 75"
        fill="none"
        stroke="rgba(255,255,255,0.08)"
        strokeWidth="12"
        strokeLinecap="round"
      />
      {/* Progress */}
      <path
        d="M 10 75 A 70 70 0 0 1 150 75"
        fill="none"
        stroke={color}
        strokeWidth="12"
        strokeLinecap="round"
        strokeDasharray={circumference}
        strokeDashoffset={dashOffset}
        style={{ filter: `drop-shadow(0 0 6px ${color})` }}
      />
    </svg>
  );
}

interface Props {
  result: ScanResult;
}

export function RiskMeter({ result }: Props) {
  const cfg = VERDICT_CONFIG[result.verdict];
  const stages = result.stages;

  return (
    <div
      className="card border"
      style={{ borderColor: cfg.glow, background: cfg.bg }}
    >
      <div className="flex flex-col sm:flex-row gap-6 items-start sm:items-center">
        {/* Gauge */}
        <div className="flex flex-col items-center min-w-[160px]">
          <div className="relative">
            <ScoreArc score={result.risk_score} />
            <div className="absolute inset-0 flex flex-col items-center justify-end pb-1">
              <span className="text-4xl font-black text-white leading-none">
                {Math.round(result.risk_score)}
              </span>
              <span className="text-xs text-white/30">/100</span>
            </div>
          </div>
          <div
            className="mt-1 px-3 py-1 rounded-full text-xs font-bold tracking-wider"
            style={{ color: cfg.color, background: `${cfg.color}22` }}
          >
            {cfg.label}
          </div>
        </div>

        {/* Details */}
        <div className="flex-1 min-w-0">
          {/* URL */}
          <div className="flex items-center gap-2 mb-3">
            <span className="text-xs text-white/40 shrink-0">URL</span>
            <code className="text-sm text-white truncate">{result.url}</code>
          </div>

          {result.final_url && result.final_url !== result.url && (
            <div className="flex items-center gap-2 mb-3">
              <span className="text-xs text-yellow-400/60 shrink-0">→ final</span>
              <code className="text-sm text-white/60 truncate">{result.final_url}</code>
            </div>
          )}

          {/* Attack type */}
          {result.attack_type && result.attack_type !== "none" && (
            <div className="flex items-center gap-2 mb-3">
              <span className="text-xs text-white/40 shrink-0">Attack</span>
              <span className="px-2 py-0.5 rounded-full text-xs font-medium bg-red-500/20 text-red-400">
                {result.attack_type?.replace(/_/g, " ")}
              </span>
              {result.targeted_brand && (
                <span className="px-2 py-0.5 rounded-full text-xs font-medium bg-orange-500/20 text-orange-400">
                  targeting {result.targeted_brand}
                </span>
              )}
            </div>
          )}

          {/* Confidence */}
          <div className="flex items-center gap-2 mb-4">
            <span className="text-xs text-white/40 shrink-0">Confidence</span>
            <div className="flex-1 h-1.5 bg-white/10 rounded-full max-w-[120px]">
              <div
                className="h-full rounded-full"
                style={{
                  width: `${result.confidence * 100}%`,
                  background: cfg.color,
                }}
              />
            </div>
            <span className="text-xs text-white/40">{Math.round(result.confidence * 100)}%</span>
          </div>

          {/* Stage score pills */}
          <div className="flex flex-wrap gap-2">
            {stages.url_intel && (
              <ScorePill label="URL Intel" score={stages.url_intel.score} />
            )}
            {stages.content?.available && (
              <ScorePill label="Content" score={stages.content.score} />
            )}
            {stages.visual?.available && (
              <ScorePill label="Visual" score={stages.visual.score} />
            )}
            {stages.llm?.available && (
              <ScorePill label="LLM" score={stages.llm.score} />
            )}
            {stages.ensemble?.available && (
              <ScorePill label="Ensemble" score={stages.ensemble.score} />
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

function ScorePill({ label, score }: { label: string; score: number }) {
  const color =
    score < 20 ? "text-green-400 bg-green-400/10" :
    score < 40 ? "text-teal-400 bg-teal-400/10" :
    score < 60 ? "text-yellow-400 bg-yellow-400/10" :
    score < 75 ? "text-orange-400 bg-orange-400/10" : "text-red-400 bg-red-400/10";

  return (
    <div className={`flex items-center gap-1.5 px-2 py-1 rounded-lg text-xs font-medium ${color}`}>
      <span className="text-white/40">{label}</span>
      <span>{Math.round(score)}</span>
    </div>
  );
}
