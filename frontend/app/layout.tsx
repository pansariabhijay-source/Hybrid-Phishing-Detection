import type { Metadata } from "next";
import "./globals.css";
import { DottedSurface } from "@/components/ui/dotted-surface";

export const metadata: Metadata = {
  title: "PhishGuard AI — Phishing Detection Platform",
  description:
    "Production-grade phishing detection with 5-stage analysis: URL intelligence, content analysis, visual detection, LLM reasoning, and ML ensemble.",
  keywords: ["phishing detection", "URL scanner", "cybersecurity", "AI security"],
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body>
        {/* Three.js animated dotted surface — fixed behind everything */}
        <DottedSurface />

        {/* Navbar */}
        <header
          className="fixed top-0 inset-x-0 z-50 h-14 flex items-center px-6 border-b border-white/5"
          style={{ background: "rgba(2, 8, 24, 0.80)", backdropFilter: "blur(20px)" }}
        >
          <a href="/" className="flex items-center gap-2.5 group">
            <div className="w-7 h-7 rounded-lg bg-blue-500/20 border border-blue-500/40 flex items-center justify-center group-hover:border-blue-400/60 transition-colors">
              <svg className="w-4 h-4 text-blue-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                  d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
              </svg>
            </div>
            <span className="text-sm font-semibold text-white tracking-tight">
              Phish<span className="text-gradient">Guard</span>
              <span className="ml-1.5 text-xs font-normal text-white/20">AI</span>
            </span>
          </a>

          <nav className="ml-8 flex items-center gap-1">
            {[
              { href: "/",        label: "Home"    },
              { href: "/scanner", label: "Scanner" },
            ].map((link) => (
              <a
                key={link.href}
                href={link.href}
                className="px-3 py-1.5 rounded-lg text-xs font-medium text-white/40 hover:text-white/80 hover:bg-white/5 transition-all"
              >
                {link.label}
              </a>
            ))}
          </nav>

          <div className="ml-auto flex items-center gap-3">
            <span className="hidden sm:flex items-center gap-1.5 text-xs text-white/25">
              <span className="w-1.5 h-1.5 rounded-full bg-green-400 animate-pulse" />
              API Live
            </span>
            <a
              href="https://github.com/pansariabhijay-source/Hybrid-Phishing-Detection"
              target="_blank"
              rel="noopener noreferrer"
              className="flex items-center gap-1.5 text-xs font-medium text-white/40 hover:text-white/70 transition-colors"
            >
              <svg className="w-3.5 h-3.5" fill="currentColor" viewBox="0 0 24 24">
                <path d="M12 0C5.374 0 0 5.373 0 12c0 5.302 3.438 9.8 8.207 11.387.599.111.793-.261.793-.577v-2.234c-3.338.726-4.033-1.416-4.033-1.416-.546-1.387-1.333-1.756-1.333-1.756-1.089-.745.083-.729.083-.729 1.205.084 1.839 1.237 1.839 1.237 1.07 1.834 2.807 1.304 3.492.997.107-.775.418-1.305.762-1.604-2.665-.305-5.467-1.334-5.467-5.931 0-1.311.469-2.381 1.236-3.221-.124-.303-.535-1.524.117-3.176 0 0 1.008-.322 3.301 1.23A11.509 11.509 0 0112 5.803c1.02.005 2.047.138 3.006.404 2.291-1.552 3.297-1.23 3.297-1.23.653 1.653.242 2.874.118 3.176.77.84 1.235 1.911 1.235 3.221 0 4.609-2.807 5.624-5.479 5.921.43.372.823 1.102.823 2.222v3.293c0 .319.192.694.801.576C20.566 21.797 24 17.3 24 12c0-6.627-5.373-12-12-12z" />
              </svg>
              GitHub
            </a>
          </div>
        </header>

        {/* Page content */}
        <main className="pt-14 min-h-screen">
          {children}
        </main>
      </body>
    </html>
  );
}
