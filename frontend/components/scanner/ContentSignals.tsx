"use client";

import type { ContentResult } from "@/lib/types";

interface Props {
  content: ContentResult;
}

function Signal({
  label,
  value,
  danger,
}: {
  label: string;
  value: string | number | boolean;
  danger?: boolean;
}) {
  const isTrue = value === true;
  const isFalse = value === false;
  return (
    <div className="flex items-center justify-between py-1.5 border-b border-white/5 last:border-0">
      <span className="text-xs text-white/40">{label}</span>
      <span
        className={`text-xs font-mono font-medium ${
          danger && isTrue
            ? "text-red-400"
            : isFalse
            ? "text-green-400"
            : isTrue
            ? "text-white/60"
            : "text-white/60"
        }`}
      >
        {typeof value === "boolean" ? (value ? "Yes" : "No") : String(value)}
      </span>
    </div>
  );
}

export function ContentSignals({ content }: Props) {
  return (
    <div className="card border border-white/5">
      <div className="flex items-center gap-2 mb-4">
        <div className="w-6 h-6 rounded-full bg-blue-400/20 flex items-center justify-center">
          <svg
            className="w-3.5 h-3.5 text-blue-400"
            fill="none"
            viewBox="0 0 24 24"
            stroke="currentColor"
          >
            <path
              strokeLinecap="round"
              strokeLinejoin="round"
              strokeWidth={2}
              d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"
            />
          </svg>
        </div>
        <h3 className="text-sm font-semibold text-white">Page Content Analysis</h3>
        <span
          className={`ml-auto text-xs font-mono px-2 py-0.5 rounded-full ${
            content.score > 70
              ? "text-red-400 bg-red-400/10"
              : content.score > 40
              ? "text-orange-400 bg-orange-400/10"
              : "text-green-400 bg-green-400/10"
          }`}
        >
          {Math.round(content.score)}/100
        </span>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-6">
        <div>
          <Signal label="Login form" value={content.has_login_form} danger />
          <Signal label="Password field" value={content.has_password_field} danger />
          <Signal label="External form action" value={content.form_submits_externally} danger />
          <Signal label="Obfuscated scripts" value={content.obfuscated_scripts} danger={content.obfuscated_scripts > 0} />
        </div>
        <div>
          <Signal
            label="Brand keywords"
            value={content.brand_keywords.length > 0 ? content.brand_keywords.join(", ") : "None"}
          />
          <Signal label="Cloaking detected" value={content.cloaking_detected} danger />
          <Signal label="External scripts" value={content.external_script_count} />
          <Signal label="iFrames" value={content.iframe_count} danger={content.iframe_count > 2} />
        </div>
      </div>

      {content.title && (
        <div className="mt-3 pt-3 border-t border-white/5">
          <div className="flex items-center gap-2">
            <span className="text-xs text-white/30">Page title:</span>
            <span className="text-xs font-mono text-white/50 truncate">{content.title}</span>
          </div>
        </div>
      )}
    </div>
  );
}
