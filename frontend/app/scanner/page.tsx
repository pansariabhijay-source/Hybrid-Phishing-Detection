"use client";

import { useState } from "react";
import { scanURL } from "@/lib/api";
import type { ScanMode, ScanResult, ScanState } from "@/lib/types";
import { ScanInput } from "@/components/scanner/ScanInput";
import { PipelineProgress } from "@/components/scanner/PipelineProgress";
import { RiskMeter } from "@/components/scanner/RiskMeter";
import { ThreatIntelGrid } from "@/components/scanner/ThreatIntelGrid";
import { LLMAnalysis } from "@/components/scanner/LLMAnalysis";
import { ExplainabilityPanel } from "@/components/scanner/ExplainabilityPanel";
import { ContentSignals } from "@/components/scanner/ContentSignals";
import { IOCPanel } from "@/components/scanner/IOCPanel";
import { HistorySidebar } from "@/components/scanner/HistorySidebar";

const STAGE_NAMES: Record<string, string> = {
  url_intel: "URL Intelligence",
  content: "Content Analysis",
  visual: "Visual Analysis",
  llm: "LLM Analysis",
  ensemble: "ML Ensemble",
};

function StageLabel({ name, active }: { name: string; active: boolean }) {
  return (
    <div className={`flex items-center gap-2 text-sm ${active ? "text-blue-400" : "text-white/30"}`}>
      {active ? (
        <span className="w-1.5 h-1.5 rounded-full bg-blue-400 animate-pulse" />
      ) : (
        <span className="w-1.5 h-1.5 rounded-full bg-white/20" />
      )}
      {name}
    </div>
  );
}

export default function ScannerPage() {
  const [state, setState] = useState<ScanState>({ phase: "idle" });
  const [mode, setMode] = useState<ScanMode>("full");
  const [activeStages, setActiveStages] = useState<Set<string>>(new Set());

  const handleScan = async (url: string) => {
    setState({ phase: "queued", startedAt: Date.now() });
    setActiveStages(new Set());

    // Progressive stage simulation for UX
    const stageTimings: Array<[string, number]> = [
      ["stage1", 100],
      ["stage2", 1500],
      ["stage3", 2500],
      ["stage4", 4000],
      ["stage5", 5500],
    ];

    const timeouts: ReturnType<typeof setTimeout>[] = [];
    stageTimings.forEach(([stage, delay]) => {
      timeouts.push(
        setTimeout(() => setState((s) => ({ ...s, phase: stage as ScanState["phase"] })), delay)
      );
    });

    try {
      const result = await scanURL({ url, mode });
      timeouts.forEach(clearTimeout);

      // Mark completed stages
      const completed = new Set(result.stages_completed);
      setActiveStages(completed);

      setState({ phase: "complete", result, startedAt: state.startedAt });
    } catch (err: unknown) {
      timeouts.forEach(clearTimeout);
      const msg = err instanceof Error ? err.message : "Unknown error";
      setState({ phase: "error", error: msg });
    }
  };

  const result = state.result;
  const isScanning = !["idle", "complete", "error"].includes(state.phase);

  return (
    <div className="max-w-[1400px] mx-auto px-4 sm:px-6 lg:px-8 py-8">
      <div className="grid lg:grid-cols-[1fr_320px] gap-6">
        {/* Left: main scan panel */}
        <div className="space-y-6">
          {/* Header */}
          <div>
            <h1 className="text-2xl font-bold text-white mb-1">URL Scanner</h1>
            <p className="text-sm text-white/40">
              Multi-stage phishing analysis · URL intelligence · visual detection · LLM reasoning
            </p>
          </div>

          {/* Scan input */}
          <ScanInput
            onScan={handleScan}
            isLoading={isScanning}
            mode={mode}
            onModeChange={setMode}
          />

          {/* Pipeline progress */}
          {isScanning && (
            <PipelineProgress phase={state.phase} mode={mode} />
          )}

          {/* Error */}
          {state.phase === "error" && (
            <div className="card border border-red-500/30 bg-red-500/10 text-red-400">
              <div className="flex items-center gap-2 font-medium mb-1">
                <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                    d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
                </svg>
                Scan failed
              </div>
              <p className="text-sm text-red-400/70">{state.error}</p>
            </div>
          )}

          {/* Results */}
          {result && (
            <div className="space-y-6 slide-in-up">
              <RiskMeter result={result} />

              {result.stages.url_intel?.threat_intel && (
                <ThreatIntelGrid intel={result.stages.url_intel.threat_intel} />
              )}

              {result.stages.content?.available && (
                <ContentSignals content={result.stages.content} />
              )}

              {result.stages.llm?.available && (
                <LLMAnalysis llm={result.stages.llm} />
              )}

              {result.stages.ensemble?.available && (
                <ExplainabilityPanel ensemble={result.stages.ensemble} />
              )}

              {result.iocs.length > 0 && (
                <IOCPanel iocs={result.iocs} />
              )}

              {/* Scan metadata */}
              <div className="flex flex-wrap gap-4 text-xs text-white/30 font-mono">
                <span>ID: {result.scan_id.slice(0, 8)}…</span>
                <span>Duration: {result.scan_duration_ms}ms</span>
                <span>Mode: {mode}</span>
                <span>Stages: {result.stages_completed.join(", ")}</span>
                {result.cached && <span className="text-yellow-400">⚡ cached</span>}
              </div>
            </div>
          )}
        </div>

        {/* Right: history sidebar */}
        <div className="lg:sticky lg:top-20 lg:self-start">
          <HistorySidebar
            onSelect={handleScan}
            currentScanId={result?.scan_id}
          />
        </div>
      </div>
    </div>
  );
}
