export type Verdict = "SAFE" | "LOW_RISK" | "SUSPICIOUS" | "LIKELY_PHISHING" | "PHISHING";
export type ScanMode = "fast" | "full" | "deep";
export type Confidence = "low" | "medium" | "high";

export interface ScanRequest {
  url: string;
  mode: ScanMode;
  follow_redirects?: boolean;
}

// ── Threat Intelligence ──────────────────────────────────────────────────────

export interface VirusTotalResult {
  available: boolean;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  detection_ratio: number;
  permalink?: string;
  engines_flagging: string[];
}

export interface GSBResult {
  available: boolean;
  is_safe: boolean;
  threat_type?: string;
  platform_type?: string;
}

export interface OpenPhishResult {
  listed: boolean;
  last_seen?: string;
}

export interface URLHausResult {
  listed: boolean;
  threat?: string;
  url_status?: string;
  tags: string[];
}

export interface AbuseIPDBResult {
  available: boolean;
  abuse_score: number;
  country_code?: string;
  isp?: string;
  total_reports: number;
}

export interface ThreatIntel {
  virustotal?: VirusTotalResult;
  google_safe_browsing?: GSBResult;
  openphish?: OpenPhishResult;
  urlhaus?: URLHausResult;
  abuseipdb?: AbuseIPDBResult;
}

// ── Domain Info ──────────────────────────────────────────────────────────────

export interface DomainInfo {
  domain: string;
  tld: string;
  subdomain?: string;
  is_ip: boolean;
  age_days?: number;
  is_newly_registered: boolean;
  registrar?: string;
  country?: string;
  ssl_issuer?: string;
  ssl_days_valid?: number;
  ssl_is_wildcard: boolean;
  dns_a_records: string[];
  has_mx: boolean;
  has_spf: boolean;
  has_dmarc: boolean;
  in_tranco_top_1m: boolean;
}

// ── Stage Results ─────────────────────────────────────────────────────────────

export interface StageSignal {
  name: string;
  value: unknown;
  weight: number;
  is_suspicious: boolean;
  description: string;
}

export interface URLIntelResult {
  score: number;
  signals: StageSignal[];
  domain_info?: DomainInfo;
  threat_intel?: ThreatIntel;
  typosquat_target?: string;
  homoglyph_detected: boolean;
  is_url_shortener: boolean;
  redirect_chain: string[];
  final_url?: string;
  duration_ms: number;
}

export interface ContentResult {
  score: number;
  available: boolean;
  signals: StageSignal[];
  has_login_form: boolean;
  has_password_field: boolean;
  has_payment_field: boolean;
  form_submits_externally: boolean;
  iframe_count: number;
  external_script_count: number;
  obfuscated_scripts: number;
  brand_keywords: string[];
  title?: string;
  cloaking_detected: boolean;
  duration_ms: number;
}

export interface VisualResult {
  score: number;
  available: boolean;
  screenshot_path?: string;
  ocr_text?: string;
  brand_detected?: string;
  brand_confidence: number;
  template_match?: string;
  template_confidence: number;
  fake_security_indicators: boolean;
  duration_ms: number;
}

export interface LLMResult {
  score: number;
  available: boolean;
  attack_type?: string;
  targeted_brand?: string;
  confidence: Confidence;
  key_indicators: string[];
  reasoning?: string;
  model_used?: string;
  duration_ms: number;
}

export interface SHAPFeature {
  feature: string;
  value: number;
  shap_value: number;
  impact: "increases_risk" | "decreases_risk";
}

export interface EnsembleResult {
  score: number;
  available: boolean;
  model_probabilities: Record<string, number>;
  top_shap_features: SHAPFeature[];
  feature_count: number;
  duration_ms: number;
}

export interface PipelineStages {
  url_intel?: URLIntelResult;
  content?: ContentResult;
  visual?: VisualResult;
  llm?: LLMResult;
  ensemble?: EnsembleResult;
}

// ── Final Result ─────────────────────────────────────────────────────────────

export interface IOC {
  type: "domain" | "ip" | "url" | "hash" | "email" | "asn";
  value: string;
  context: string;
  severity: "critical" | "high" | "medium" | "low";
}

export type ScanHistoryItem = ScanSummary & { scanned_at: string };

export interface ScanResult {
  scan_id: string;
  url: string;
  final_url?: string;
  verdict: Verdict;
  risk_score: number;
  confidence: number;
  attack_type?: string;
  targeted_brand?: string;
  stages: PipelineStages;
  iocs: IOC[];
  stages_completed: string[];
  scan_duration_ms: number;
  cached: boolean;
  timestamp: string;
}

// ── History ──────────────────────────────────────────────────────────────────

export interface ScanSummary {
  scan_id: string;
  url: string;
  verdict: Verdict;
  risk_score: number;
  attack_type?: string;
  targeted_brand?: string;
  scan_duration_ms: number;
  timestamp: string;
}

export interface HistoryResponse {
  items: ScanSummary[];
  total: number;
  page: number;
  page_size: number;
}

// ── UI State ─────────────────────────────────────────────────────────────────

export type ScanPhase =
  | "idle"
  | "queued"
  | "stage1"
  | "stage2"
  | "stage3"
  | "stage4"
  | "stage5"
  | "aggregating"
  | "complete"
  | "error";

export interface ScanState {
  phase: ScanPhase;
  result?: ScanResult;
  error?: string;
  startedAt?: number;
}
