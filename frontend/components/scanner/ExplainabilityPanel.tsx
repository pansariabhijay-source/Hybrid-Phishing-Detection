"use client";

import type { EnsembleResult, SHAPFeature } from "@/lib/types";

interface Props {
  ensemble: EnsembleResult;
}

function SHAPBar({ feature }: { feature: SHAPFeature }) {
  const isRisk = feature.impact === "increases_risk";
  const absVal = Math.abs(feature.shap_value);
  const maxWidth = 120;
  const width = Math.min(absVal * 1000, maxWidth);

  return (
    <div className="flex items-center gap-3 py-1.5">
      <div className="w-36 shrink-0 text-xs text-white/50 truncate text-right font-mono">
        {feature.feature}
      </div>
      <div className="flex items-center gap-1.5 flex-1">
        {isRisk ? (
          <>
            <div className="w-24" /> {/* spacer */}
            <div
              className="h-4 rounded-r-sm bg-red-400/70"
              style={{ width: `${width}px` }}
            />
          </>
        ) : (
          <>
            <div
              className="h-4 rounded-l-sm bg-green-400/70"
              style={{ width: `${width}px`, marginLeft: `${maxWidth - width}px` }}
            />
            <div className="w-24" />
          </>
        )}
        <span className={`text-xs ml-2 font-mono ${isRisk ? "text-red-400" : "text-green-400"}`}>
          {isRisk ? "+" : ""}{feature.shap_value.toFixed(3)}
        </span>
      </div>
      <div className="w-16 shrink-0 text-xs text-white/30 font-mono">
        = {typeof feature.value === "number" ? feature.value.toFixed(2) : feature.value}
      </div>
    </div>
  );
}

export function ExplainabilityPanel({ ensemble }: Props) {
  return (
    <div className="card border border-white/5">
      <div className="flex items-center gap-2 mb-4">
        <div className="w-6 h-6 rounded-full bg-green-400/20 flex items-center justify-center">
          <svg className="w-3.5 h-3.5 text-green-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
              d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z" />
          </svg>
        </div>
        <h3 className="text-sm font-semibold text-white">ML Ensemble — SHAP Explainability</h3>
        <span className="ml-auto text-xs text-white/20 font-mono">
          {ensemble.feature_count} features
        </span>
      </div>

      {/* Model scores */}
      {Object.entries(ensemble.model_probabilities).length > 0 && (
        <div className="flex gap-3 mb-4 flex-wrap">
          {Object.entries(ensemble.model_probabilities).map(([model, prob]) => (
            <div key={model} className="flex items-center gap-1.5 text-xs">
              <span className="text-white/30">{model}:</span>
              <span className={`font-mono font-medium ${
                prob > 75 ? "text-red-400" : prob > 50 ? "text-orange-400" : "text-green-400"
              }`}>
                {Math.round(prob)}%
              </span>
            </div>
          ))}
        </div>
      )}

      {/* SHAP waterfall */}
      {ensemble.top_shap_features.length > 0 ? (
        <div>
          <div className="flex items-center gap-3 pb-2 mb-1 border-b border-white/5 text-xs text-white/20">
            <div className="w-36 text-right">feature</div>
            <div className="flex-1 flex items-center gap-2">
              <div className="text-green-400">↑ safer</div>
              <div className="flex-1" />
              <div className="text-red-400">more risk ↑</div>
            </div>
            <div className="w-16">value</div>
          </div>
          {ensemble.top_shap_features.map((f, i) => (
            <SHAPBar key={i} feature={f} />
          ))}
        </div>
      ) : (
        <div className="text-sm text-white/20">
          SHAP values not available. Install the <code className="font-mono">shap</code> package.
        </div>
      )}
    </div>
  );
}
