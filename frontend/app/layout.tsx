import type { Metadata } from "next";
import { Inter } from "next/font/google";
import Link from "next/link";
import "./globals.css";

const inter = Inter({ subsets: ["latin"], variable: "--font-inter" });

export const metadata: Metadata = {
  title: "PhishGuard v2 — Production Phishing Detection",
  description:
    "5-stage phishing detection: URL intelligence, content analysis, visual analysis, LLM reasoning, and ML ensemble.",
  icons: { icon: "/favicon.ico" },
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className={inter.variable}>
      <body className="min-h-screen antialiased">
        <nav className="sticky top-0 z-50 border-b border-white/5 backdrop-blur-xl bg-[#060d1f]/80">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-14 flex items-center justify-between">
            <Link href="/" className="flex items-center gap-2 font-bold text-white">
              <svg className="w-6 h-6 text-blue-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                  d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
              </svg>
              <span className="text-gradient">PhishGuard</span>
              <span className="text-xs text-blue-400/60 font-mono">v2</span>
            </Link>

            <div className="flex items-center gap-1">
              <Link
                href="/scanner"
                className="px-3 py-1.5 text-sm text-white/70 hover:text-white hover:bg-white/5 rounded-lg transition-colors"
              >
                Scanner
              </Link>
              <Link
                href="/dashboard"
                className="px-3 py-1.5 text-sm text-white/70 hover:text-white hover:bg-white/5 rounded-lg transition-colors"
              >
                Dashboard
              </Link>
              <a
                href="/api/docs"
                className="px-3 py-1.5 text-sm text-white/70 hover:text-white hover:bg-white/5 rounded-lg transition-colors"
              >
                API Docs
              </a>
            </div>
          </div>
        </nav>

        <main>{children}</main>

        <footer className="mt-24 border-t border-white/5 py-8 text-center text-sm text-white/30">
          PhishGuard v2 — Production Phishing Detection Platform
        </footer>
      </body>
    </html>
  );
}
