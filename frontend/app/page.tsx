"use client";

import Link from "next/link";

const DETECTION_CAPABILITIES = [
  { label: "Brand Impersonation", icon: "🎭" },
  { label: "Typosquatting", icon: "🔤" },
  { label: "Homoglyph Attacks", icon: "🔡" },
  { label: "Credential Harvesting", icon: "🎣" },
  { label: "URL Shortener Cloaking", icon: "🔗" },
  { label: "New Domain Registration", icon: "📅" },
  { label: "Visual Login Clones", icon: "👁️" },
  { label: "OAuth Phishing", icon: "🔑" },
  { label: "Banking Scams", icon: "🏦" },
  { label: "Crypto Wallet Phishing", icon: "₿" },
  { label: "AI-Generated Pages", icon: "🤖" },
  { label: "Redirect Chain Cloaking", icon: "↩️" },
];

const PIPELINE_STAGES = [
  {
    number: 1,
    name: "URL Intelligence",
    desc: "DNS, WHOIS, SSL, VirusTotal, Google Safe Browsing, typosquatting, homoglyph analysis",
    color: "text-blue-400",
    bg: "bg-blue-400/10 border-blue-400/20",
  },
  {
    number: 2,
    name: "Content Analysis",
    desc: "Page fetch, form analysis, credential fields, obfuscated scripts, cloaking detection",
    color: "text-purple-400",
    bg: "bg-purple-400/10 border-purple-400/20",
  },
  {
    number: 3,
    name: "Visual Intelligence",
    desc: "Playwright screenshot, OCR, brand logo detection, phishing template matching",
    color: "text-cyan-400",
    bg: "bg-cyan-400/10 border-cyan-400/20",
  },
  {
    number: 4,
    name: "LLM Analysis",
    desc: "Claude Opus as senior threat analyst — attack type, targeted brand, reasoning chain",
    color: "text-amber-400",
    bg: "bg-amber-400/10 border-amber-400/20",
  },
  {
    number: 5,
    name: "ML Ensemble",
    desc: "LightGBM + XGBoost + CatBoost stacking with SHAP explainability",
    color: "text-green-400",
    bg: "bg-green-400/10 border-green-400/20",
  },
];

export default function HomePage() {
  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
      {/* Hero */}
      <section className="py-24 text-center">
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-blue-400/20 bg-blue-400/5 text-blue-400 text-xs font-mono mb-8">
          <span className="w-1.5 h-1.5 rounded-full bg-green-400 animate-pulse" />
          Production-Ready · 5-Stage Pipeline · LLM-Powered
        </div>

        <h1 className="text-5xl sm:text-7xl font-black mb-6 leading-tight">
          <span className="text-white">Detect phishing</span>
          <br />
          <span className="text-gradient">before it strikes</span>
        </h1>

        <p className="text-xl text-white/50 max-w-2xl mx-auto mb-10">
          Multi-stage detection combining URL intelligence, visual analysis,
          Claude LLM reasoning, and a calibrated ML ensemble —
          built to the standard of Google Safe Browsing and Palo Alto Wildfire.
        </p>

        <div className="flex flex-col sm:flex-row gap-3 justify-center">
          <Link
            href="/scanner"
            className="inline-flex items-center gap-2 px-6 py-3 bg-blue-500 hover:bg-blue-400 text-white font-semibold rounded-xl transition-colors glow-blue"
          >
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
            </svg>
            Scan a URL
          </Link>
          <a
            href="/api/docs"
            className="inline-flex items-center gap-2 px-6 py-3 bg-white/5 hover:bg-white/10 text-white font-semibold rounded-xl border border-white/10 transition-colors"
          >
            API Reference
          </a>
        </div>
      </section>

      {/* Pipeline stages */}
      <section className="py-16">
        <h2 className="text-2xl font-bold text-white mb-2 text-center">5-Stage Detection Pipeline</h2>
        <p className="text-white/40 text-center mb-12">
          Every URL passes through all available stages concurrently
        </p>
        <div className="grid sm:grid-cols-2 lg:grid-cols-5 gap-4">
          {PIPELINE_STAGES.map((stage) => (
            <div key={stage.number} className={`card border ${stage.bg} hover:scale-[1.02] transition-transform`}>
              <div className={`text-3xl font-black font-mono mb-3 ${stage.color}`}>
                0{stage.number}
              </div>
              <h3 className="font-semibold text-white mb-2 text-sm">{stage.name}</h3>
              <p className="text-xs text-white/40 leading-relaxed">{stage.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Detection capabilities */}
      <section className="py-16">
        <h2 className="text-2xl font-bold text-white mb-2 text-center">
          Detection Coverage
        </h2>
        <p className="text-white/40 text-center mb-12">
          Attack types detected by v2 (all blind spots in v1 are covered)
        </p>
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-3">
          {DETECTION_CAPABILITIES.map((cap) => (
            <div
              key={cap.label}
              className="flex items-center gap-3 card py-3 px-4 hover:border-white/15 transition-colors"
            >
              <span className="text-xl">{cap.icon}</span>
              <span className="text-sm text-white/70">{cap.label}</span>
            </div>
          ))}
        </div>
      </section>

      {/* v1 vs v2 comparison */}
      <section className="py-16">
        <h2 className="text-2xl font-bold text-white mb-8 text-center">v1 vs v2</h2>
        <div className="card overflow-hidden p-0">
          <table className="w-full text-sm">
            <thead className="bg-white/5">
              <tr>
                <th className="text-left px-6 py-3 text-white/50 font-medium">Capability</th>
                <th className="text-center px-6 py-3 text-white/50 font-medium">v1 (broken)</th>
                <th className="text-center px-6 py-3 text-white/50 font-medium">v2 (this)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {[
                ["ML model accuracy", "Labels inverted — 0% useful", "Correctly trained ensemble"],
                ["Backend", "Sync Flask", "Async FastAPI"],
                ["Threat intel APIs", "VT + GSB only", "VT + GSB + OpenPhish + URLHaus + AbuseIPDB"],
                ["Homoglyph detection", "❌", "✅"],
                ["Visual analysis", "❌", "✅ Playwright + OCR"],
                ["LLM reasoning", "❌", "✅ Claude Opus"],
                ["SHAP explainability", "❌", "✅"],
                ["Database", "In-memory list", "SQLite / PostgreSQL"],
                ["Cache", "TTL dict", "Redis + in-memory fallback"],
                ["Docker", "❌", "✅"],
                ["Tests", "❌", "✅ Unit + integration"],
              ].map(([cap, v1, v2]) => (
                <tr key={cap} className="hover:bg-white/2">
                  <td className="px-6 py-3 text-white/70">{cap}</td>
                  <td className="px-6 py-3 text-center text-red-400/70">{v1}</td>
                  <td className="px-6 py-3 text-center text-green-400">{v2}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
