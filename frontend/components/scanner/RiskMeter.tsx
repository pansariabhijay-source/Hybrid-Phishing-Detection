"use client";

import type { ScanResult, Verdict } from "@/lib/types";

interface Props {
  result: ScanResult;
}

const VERDICT_CONFIG: Record<Verdict, { label: string; color: string; glow: string; borderClass: string; bgClass: string }> = {
  SAFE:             { label: "Safe",            color: "#00e676", glow: "0 0 40px rgba(0,230,118,0.25)",  borderClass: "border-green-500/25",  bgClass: "from-green-500/10" },
  LOW_RISK:         { label: "Low Risk",        color: "#00d4aa", glow: "0 0 40px rgba(0,212,170,0.2)",   borderClass: "border-teal-500/25",   bgClass: "from-teal-500/8"  },
  SUSPICIOUS:       { label: "Suspicious",      color: "#fbbf24", glow: "0 0 40px rgba(251,191,36,0.2)",  borderClass: "border-yellow-500/25", bgClass: "from-yellow-500/8"},
  LIKELY_PHISHING:  { label: "Likely Phishing", color: "#f97316", glow: "0 0 40px rgba(249,115,22,0.3)",  borderClass: "border-orange-500/30", bgClass: "from-orange-500/10"},
  PHISHING:         { label: "PHISHING",        color: "#f43f5e", glow: "0 0 50px rgba(244,63,94,0.4)",   borderClass: "border-red-500/40",    bgClass: "from-red-500/12" },
};

function ArcGauge({ score, color }: { score: number; color: string }) {
  const R = 78, CX = 100, CY = 92;
  const START = -200, SWEEP = 220;
  const toRad = (d: number) => (d * Math.PI) / 180;
  const arc = (s: number, e: number) => {
    const x1 = CX + R * Math.cos(toRad(s)), y1 = CY + R * Math.sin(toRad(s));
    const x2 = CX + R * Math.cos(toRad(e)), y2 = CY + R * Math.sin(toRad(e));
    return `M ${x1} ${y1} A ${R} ${R} 0 ${e - s > 180 ? 1 : 0} 1 ${x2} ${y2}`;
  };
  const fillEnd = START + (score / 100) * SWEEP;
  return (
    <svg width="200" height="108" viewBox="0 0 200 108">
      <defs>
        <filter id="arc-glow"><feGaussianBlur stdDeviation="3" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
      </defs>
      <path d={arc(START, START + SWEEP)} fill="none" stroke="rgba(255,255,255,0.06)" strokeWidth="10" strokeLinecap="round"/>
      {score > 0 && (
        <path d={arc(START, fillEnd)} fill="none" stroke={color} strokeWidth="10" strokeLinecap="round" filter="url(#arc-glow)"/>
      )}
      <text x={CX} y={CY - 4} textAnchor="middle" fontSize="34" fontWeight="700" fill="white" fontFamily="Inter,sans-serif">
        {Math.round(score)}
      </text>
      <text x={CX} y={CY + 14} textAnchor="middle" fontSize="9.5" fill="rgba(255,255,255,0.28)" fontFamily="Inter,sans-serif" letterSpacing="2">
        RISK SCORE
      </text>
    </svg>
  );
}

function StageChip({ label, score }: { label: string; score: number }) {
  const cls =
    score > 70 ? "text-red-400 border-red-500/20 bg-red-500/8"     :
    score > 40 ? "text-yellow-400 border-yellow-500/20 bg-yellow-500/8" :
                 "text-green-400 border-green-500/20 bg-green-500/8";
  return (
    <div className={`flex items-center gap-1 px-2 py-0.5 rounded-lg border text-xs ${cls}`}>
      <span className="text-white/25">{label}</span>
      <span className="font-mono font-semibold">{Math.round(score)}</span>
    </div>
  );
}

export function RiskMeter({ result }: Props) {
  const cfg = VERDICT_CONFIG[result.verdict] ?? VERDICT_CONFIG.SUSPICIOUS;
  return (
    <div
      className={`card border ${cfg.borderClass} bg-gradient-to-br ${cfg.bgClass} to-transparent`}
      style={{ boxShadow: cfg.glow }}
    >
      <div className="flex flex-col sm:flex-row items-center gap-6">
        <div className="shrink-0">
          <ArcGauge score={result.risk_score} color={cfg.color} />
        </div>

        <div className="flex-1 min-w-0 space-y-3 text-center sm:text-left">
          <div>
            <div className="text-2xl font-bold tracking-tight" style={{ color: cfg.color }}>
              {cfg.label}
            </div>
            <p className="text-xs text-white/35 font-mono mt-1 truncate">
              {result.url}
            </p>
          </div>

          <div className="flex flex-wrap gap-2 justify-center sm:justify-start">
            <div className="flex items-center gap-1.5 text-xs">
              <span className="text-white/25">Confidence</span>
              <span className="font-semibold text-white">{Math.round((result.confidence ?? 0) * 100)}%</span>
            </div>
            {result.attack_type && result.attack_type !== "none" && (
              <span className="px-2 py-0.5 rounded-full border border-red-500/30 bg-red-500/10 text-xs text-red-400">
                {result.attack_type.replace(/_/g, " ")}
              </span>
            )}
            {result.targeted_brand && (
              <span className="px-2 py-0.5 rounded-full border border-orange-500/30 bg-orange-500/10 text-xs text-orange-400">
                Targeting {result.targeted_brand}
              </span>
            )}
          </div>

          {/* Stage score chips */}
          <div className="flex flex-wrap gap-1.5">
            {result.stages.url_intel && <StageChip label="URL Intel" score={result.stages.url_intel.score} />}
            {result.stages.content?.available && <StageChip label="Content" score={result.stages.content.score} />}
            {result.stages.visual?.available && <StageChip label="Visual" score={result.stages.visual.score} />}
            {result.stages.llm?.available && <StageChip label="LLM" score={result.stages.llm.score} />}
            {result.stages.ensemble?.available && <StageChip label="ML" score={result.stages.ensemble.score} />}
          </div>

          <div className="text-xs text-white/20">
            Scan ID <span className="font-mono">{result.scan_id.slice(0, 8)}</span>
            {" · "}{result.scan_duration_ms}ms
            {result.cached && " · ⚡ cached"}
          </div>
        </div>
      </div>
    </div>
  );
}
