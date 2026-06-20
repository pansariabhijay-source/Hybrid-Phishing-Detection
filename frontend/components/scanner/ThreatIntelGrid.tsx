"use client";

import type { ThreatIntel } from "@/lib/types";

interface Props {
  intel: ThreatIntel;
}

export function ThreatIntelGrid({ intel }: Props) {
  return (
    <div>
      <h3 className="text-sm font-semibold text-white/50 mb-3 uppercase tracking-wider">
        Threat Intelligence
      </h3>
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        {/* VirusTotal */}
        {intel.virustotal?.available && (
          <div className={`card py-3 px-4 border ${
            intel.virustotal.malicious > 0
              ? "border-red-500/30 bg-red-500/10"
              : "border-white/5"
          }`}>
            <div className="text-xs text-white/40 mb-1">VirusTotal</div>
            {intel.virustotal.malicious > 0 ? (
              <div className="text-red-400 font-bold text-lg">
                {intel.virustotal.malicious}
                <span className="text-xs font-normal text-white/30 ml-1">malicious</span>
              </div>
            ) : (
              <div className="text-green-400 font-medium text-sm">Clean</div>
            )}
            {intel.virustotal.suspicious > 0 && (
              <div className="text-yellow-400 text-xs">{intel.virustotal.suspicious} suspicious</div>
            )}
          </div>
        )}

        {/* Google Safe Browsing */}
        {intel.google_safe_browsing?.available && (
          <div className={`card py-3 px-4 border ${
            !intel.google_safe_browsing.is_safe
              ? "border-red-500/30 bg-red-500/10"
              : "border-white/5"
          }`}>
            <div className="text-xs text-white/40 mb-1">Google Safe Browsing</div>
            {intel.google_safe_browsing.is_safe ? (
              <div className="text-green-400 font-medium text-sm">Safe</div>
            ) : (
              <>
                <div className="text-red-400 font-medium text-sm">DANGEROUS</div>
                {intel.google_safe_browsing.threat_type && (
                  <div className="text-red-400/60 text-xs mt-0.5">
                    {intel.google_safe_browsing.threat_type.replace(/_/g, " ")}
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {/* OpenPhish */}
        <div className={`card py-3 px-4 border ${
          intel.openphish?.listed ? "border-red-500/30 bg-red-500/10" : "border-white/5"
        }`}>
          <div className="text-xs text-white/40 mb-1">OpenPhish</div>
          {intel.openphish?.listed ? (
            <div className="text-red-400 font-medium text-sm">LISTED</div>
          ) : (
            <div className="text-green-400 font-medium text-sm">Clean</div>
          )}
        </div>

        {/* URLHaus */}
        <div className={`card py-3 px-4 border ${
          intel.urlhaus?.listed ? "border-red-500/30 bg-red-500/10" : "border-white/5"
        }`}>
          <div className="text-xs text-white/40 mb-1">URLHaus</div>
          {intel.urlhaus?.listed ? (
            <>
              <div className="text-red-400 font-medium text-sm">LISTED</div>
              {intel.urlhaus.threat && (
                <div className="text-red-400/60 text-xs">{intel.urlhaus.threat}</div>
              )}
            </>
          ) : (
            <div className="text-green-400 font-medium text-sm">Clean</div>
          )}
        </div>

        {/* AbuseIPDB */}
        {intel.abuseipdb?.available && (
          <div className={`card py-3 px-4 border ${
            intel.abuseipdb.abuse_score > 50 ? "border-orange-500/30 bg-orange-500/10" : "border-white/5"
          }`}>
            <div className="text-xs text-white/40 mb-1">AbuseIPDB</div>
            <div className={`font-bold text-lg ${
              intel.abuseipdb.abuse_score > 75 ? "text-red-400" :
              intel.abuseipdb.abuse_score > 50 ? "text-orange-400" :
              intel.abuseipdb.abuse_score > 25 ? "text-yellow-400" : "text-green-400"
            }`}>
              {intel.abuseipdb.abuse_score}%
            </div>
            <div className="text-xs text-white/30">abuse confidence</div>
          </div>
        )}
      </div>
    </div>
  );
}
