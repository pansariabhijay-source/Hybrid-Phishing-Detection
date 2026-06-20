import type {
  HistoryResponse,
  ScanRequest,
  ScanResult,
  ScanSummary,
} from "./types";

const API_BASE =
  process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000/api/v1";

class APIError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string
  ) {
    super(message);
    this.name = "APIError";
  }
}

async function request<T>(
  path: string,
  options?: RequestInit
): Promise<T> {
  const url = `${API_BASE}${path}`;
  const resp = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });

  if (!resp.ok) {
    let errBody: Record<string, string> = {};
    try {
      errBody = await resp.json();
    } catch {}
    throw new APIError(
      resp.status,
      errBody.error ?? "UNKNOWN",
      errBody.message ?? `Request failed: ${resp.status}`
    );
  }

  return resp.json() as Promise<T>;
}

// ── Scan ──────────────────────────────────────────────────────────────────────

export async function scanURL(req: ScanRequest): Promise<ScanResult> {
  return request<ScanResult>("/scan", {
    method: "POST",
    body: JSON.stringify(req),
  });
}

export async function getScan(scanId: string): Promise<ScanResult> {
  return request<ScanResult>(`/scan/${scanId}`);
}

// ── History ───────────────────────────────────────────────────────────────────

export async function getHistory(
  page = 1,
  pageSize = 20,
  verdict?: string
): Promise<HistoryResponse> {
  const params = new URLSearchParams({
    page: String(page),
    page_size: String(pageSize),
    ...(verdict ? { verdict } : {}),
  });
  return request<HistoryResponse>(`/history?${params}`);
}

// ── Stats ─────────────────────────────────────────────────────────────────────

export async function getStats(): Promise<Record<string, unknown>> {
  return request<Record<string, unknown>>("/stats");
}

// ── Health ────────────────────────────────────────────────────────────────────

export async function getHealth(): Promise<Record<string, unknown>> {
  return request<Record<string, unknown>>("/health");
}

export async function getReadiness(): Promise<Record<string, unknown>> {
  return request<Record<string, unknown>>("/ready");
}

export { APIError };
