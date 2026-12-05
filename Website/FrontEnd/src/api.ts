export type Status = "supported" | "not_supported" | "error";

export interface ProtocolResult {
  name: string;
  status: Status;
  deprecated: boolean;
  cipher: string | null;
  detail: string | null;
}

export interface GroupResult {
  name: string;
  id: string;
  note: string;
  status: Status;
  detail: string | null;
}

export interface Report {
  domain: string;
  port: number;
  address: string;
  result: "supported" | "not supported" | "unreachable";
  summary: string;
  protocols: ProtocolResult[];
  deprecated_protocols_enabled: boolean;
  pq_groups: GroupResult[];
}

const BASE = (import.meta.env.VITE_API_BASE as string | undefined)?.replace(/\/$/, "") ?? "";

export async function checkDomain(domain: string, signal: AbortSignal): Promise<Report> {
  let res: Response;
  try {
    res = await fetch(`${BASE}/check?domain=${encodeURIComponent(domain)}`, { signal });
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") throw e;
    throw new Error("Cannot reach the checker API.");
  }
  const body: unknown = await res.json().catch(() => null);
  if (!res.ok) {
    const msg = (body as { error?: string } | null)?.error;
    throw new Error(msg ?? `API returned HTTP ${res.status}`);
  }
  const r = body as Report | null;
  if (!r || !Array.isArray(r.protocols) || !Array.isArray(r.pq_groups)) {
    throw new Error("Unexpected response from the API.");
  }
  return r;
}
