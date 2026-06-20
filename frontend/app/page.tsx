"use client";

import Link from "next/link";

const PIPELINE_STAGES = [
  {
    number: "01",
    title: "URL Intelligence",
    desc: "DNS · WHOIS · SSL · Typosquatting · Homoglyphs · VirusTotal · GSB · OpenPhish · URLHaus · AbuseIPDB",
    color: "from-blue-500/20 to-blue-600/5",
    border: "border-blue-500/20",
    icon: (
      <svg className="w-5 h-5 text-blue-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5}
          d="M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9a9 9 0 01-9-9m9 9c1.657 0 3-4.03 3-9s-1.343-9-3-9m0 18c-1.657 0-3-4.03-3-9s1.343-9 3-9m-9 9a9 9 0 019-9" />
      </svg>
    ),
  },
  {
    number: "02",
    title: "Content Analysis",
    desc: "Page fetch · Login forms · Password fields · Obfuscated JS · External submissions · Cloaking detection",
    color: "from-cyan-500/20 to-cyan-600/5",
    border: "border-cyan-500/20",
    icon: (
      <svg className="w-5 h-5 text-cyan-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5}
          d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
      </svg>
    ),
  },
  {
    number: "03",
    title: "Visual Intelligence",
    desc: "Playwright render · EasyOCR · Template matching against 8 known phishing kits · Fake badge detection",
    color: "from-violet-500/20 to-violet-600/5",
    border: "border-violet-500/20",
    icon: (
      <svg className="w-5 h-5 text-violet-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5}
          d="M15 10l4.553-2.069A1 1 0 0121 8.882v6.236a1 1 0 01-1.447.894L15 14M5 18h8a2 2 0 002-2V8a2 2 0 00-2-2H5a2 2 0 00-2 2v8a2 2 0 002 2z" />
      </svg>
    ),
  },
  {
    number: "04",
    title: "LLM Analysis",
    desc: "Claude Opus 4.8 · Chain-of-thought reasoning · Attack type classification · Targeted brand identification",
    color: "from-amber-500/20 to-amber-600/5",
    border: "border-amber-500/20",
    icon: (
      <svg className="w-5 h-5 text-amber-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5}
          d="M9.663 17h4.673M12 3v1m6.364 1.636l-.707.707M21 12h-1M4 12H3m3.343-5.657l-.707-.707m2.828 9.9a5 5 0 117.072 0l-.548.547A3.374 3.374 0 0014 18.469V19a2 2 0 11-4 0v-.531c0-.895-.356-1.754-.988-2.386l-.548-.547z" />
      </svg>
    ),
  },
  {
    number: "05",
    title: "ML Ensemble",
    desc: "Character-CNN + Transformer encoder · TF-IDF n-grams · LightGBM stacking · SHAP explainability · 76 features",
    color: "from-green-500/20 to-green-600/5",
    border: "border-green-500/20",
    icon: (
      <svg className="w-5 h-5 text-green-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5}
          d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z" />
      </svg>
    ),
  },
];

const CAPABILITIES = [
  ["Typosquatting (paypa1.com)", "Damerau-Levenshtein per segment", true],
  ["Unicode homoglyphs (Cyrillic о)", "Confusable char map (TR39)", true],
  ["Brand in subdomain (paypal.evil.com)", "Brand-in-wrong-position detection", true],
  ["DGA / high-entropy domains", "Shannon entropy threshold", true],
  ["URL shortener expansion", "Async redirect chain following", true],
  ["Cloaking (bot vs human)", "Dual user-agent comparison", true],
  ["Credential harvesting forms", "DOM password + external action", true],
  ["Visual phishing (fake MS365)", "Playwright + template matching", true],
  ["Blocklist hits", "VT 70+ engines, GSB, OpenPhish, URLHaus", true],
  ["Zero-day (not in any blocklist)", "LLM + Visual + ML ensemble", true],
];

export default function HomePage() {
  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-6 py-16 space-y-24">

      {/* Hero */}
      <section className="text-center space-y-6 pt-8">
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-blue-500/20 bg-blue-500/10 text-xs text-blue-300 font-medium mb-2">
          <span className="w-1.5 h-1.5 rounded-full bg-blue-400 animate-pulse" />
          5-Stage Multi-Pipeline Detection
        </div>

        <h1 className="text-4xl sm:text-6xl font-bold tracking-tight">
          <span className="text-white">Detect Phishing</span>
          <br />
          <span className="text-gradient">Before It Strikes</span>
        </h1>

        <p className="text-lg text-white/40 max-w-2xl mx-auto leading-relaxed">
          Enterprise-grade URL analysis combining real-time threat intelligence,
          visual detection, LLM chain-of-thought reasoning, and a Transformer-CNN
          ML ensemble — not a blacklist lookup.
        </p>

        <div className="flex items-center justify-center gap-4 pt-2">
          <Link href="/scanner" className="btn-primary inline-flex items-center gap-2 py-3 px-7 text-base">
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
            </svg>
            Scan a URL
          </Link>
          <a href="http://localhost:8000/api/docs" target="_blank" rel="noopener"
            className="btn-glass inline-flex items-center gap-2 py-3 px-7 text-base">
            API Docs
          </a>
        </div>

        {/* Stats */}
        <div className="flex items-center justify-center gap-8 pt-4">
          {[
            { value: "5", label: "Detection stages" },
            { value: "<2s", label: "Fast scan" },
            { value: "76", label: "ML features" },
            { value: "<0.3%", label: "False positive rate" },
          ].map((stat) => (
            <div key={stat.label} className="text-center">
              <div className="text-2xl font-bold text-white">{stat.value}</div>
              <div className="text-xs text-white/30 mt-0.5">{stat.label}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Pipeline stages */}
      <section>
        <h2 className="text-xs font-semibold text-white/30 uppercase tracking-widest mb-6 text-center">
          Detection Pipeline
        </h2>
        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {PIPELINE_STAGES.map((stage) => (
            <div key={stage.number}
              className={`card bg-gradient-to-br ${stage.color} border ${stage.border} group hover:scale-[1.01] transition-transform`}>
              <div className="flex items-start gap-3">
                <div className="mt-0.5 p-2 rounded-xl bg-white/5 border border-white/5">
                  {stage.icon}
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 mb-1">
                    <span className="text-xs font-mono text-white/20">{stage.number}</span>
                    <span className="text-sm font-semibold text-white">{stage.title}</span>
                  </div>
                  <p className="text-xs text-white/40 leading-relaxed">{stage.desc}</p>
                </div>
              </div>
            </div>
          ))}
          {/* Final aggregator card */}
          <div className="card bg-gradient-to-br from-rose-500/20 to-rose-600/5 border border-rose-500/20 sm:col-span-2 lg:col-span-1 flex items-center gap-4">
            <div className="p-3 rounded-xl bg-white/5 border border-white/5 shrink-0">
              <svg className="w-6 h-6 text-rose-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5}
                  d="M17 8h2a2 2 0 012 2v6a2 2 0 01-2 2h-2v4l-4-4H9a1.994 1.994 0 01-1.414-.586m0 0L11 14h4a2 2 0 002-2V6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2v4l.586-.586z" />
              </svg>
            </div>
            <div>
              <div className="text-sm font-semibold text-white mb-0.5">Adaptive Fusion</div>
              <p className="text-xs text-white/40">
                Bayesian score aggregation. Missing stages redistribute weight automatically.
                Hard overrides for definitive threat intel signals.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Detection matrix */}
      <section>
        <h2 className="text-xs font-semibold text-white/30 uppercase tracking-widest mb-6 text-center">
          What We Detect
        </h2>
        <div className="card overflow-hidden p-0">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-white/5">
                <th className="text-left px-5 py-3 text-xs text-white/30 font-medium">Attack Technique</th>
                <th className="text-left px-5 py-3 text-xs text-white/30 font-medium">Method</th>
                <th className="px-5 py-3 text-xs text-white/30 font-medium">Supported</th>
              </tr>
            </thead>
            <tbody>
              {CAPABILITIES.map(([technique, method, supported], i) => (
                <tr key={i} className="border-b border-white/5 last:border-0 hover:bg-white/3 transition-colors">
                  <td className="px-5 py-3 text-white/70 font-mono text-xs">{technique as string}</td>
                  <td className="px-5 py-3 text-white/40 text-xs">{method as string}</td>
                  <td className="px-5 py-3 text-center">
                    <span className="inline-flex items-center justify-center w-5 h-5 rounded-full bg-green-500/15">
                      <svg className="w-3 h-3 text-green-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={3} d="M5 13l4 4L19 7" />
                      </svg>
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* CTA */}
      <section className="text-center">
        <div className="card max-w-xl mx-auto bg-gradient-to-br from-blue-500/15 to-violet-500/10 border-blue-500/20">
          <h3 className="text-xl font-bold text-white mb-2">Try it now</h3>
          <p className="text-sm text-white/40 mb-5">
            Paste any suspicious URL and get a full 5-stage analysis report in seconds.
          </p>
          <Link href="/scanner" className="btn-primary inline-flex items-center gap-2">
            Open Scanner
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 7l5 5m0 0l-5 5m5-5H6" />
            </svg>
          </Link>
        </div>
      </section>

    </div>
  );
}
