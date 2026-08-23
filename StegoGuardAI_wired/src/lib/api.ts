/**
 * API client for the StegoGuard AI backend (api.py).
 *
 * Set VITE_API_BASE_URL in a .env file to point this at wherever api.py is
 * actually running (defaults to localhost for local dev alongside `uvicorn
 * api:app --reload --port 8000`).
 */
const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000";

export type ApiSeverity = {
  label: "NONE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  emoji: string;
};

export type ApiFinding = { layer: string; risk?: number; reason: string };

export type ApiScanResponse = {
  model_file: string;
  sha256: string;
  combined_risk_score: number;
  severity: ApiSeverity;
  contributing_signals: string[];
  breakdown: {
    steganography_risk: number;
    backdoor_risk: number;
    trigger_risk: number;
  };
  stego: {
    flagged_layers: { layer: string; reason: string; risk: number }[];
  };
  backdoor: {
    anomalous_layers: {
      layer: string;
      zero_ratio: number;
      outlier_ratio: number;
      finding: string;
    }[];
    cross_layer_anomalies: {
      layer: string;
      z_mean_vs_model: number;
      z_std_vs_model: number;
      finding: string;
    }[];
  };
  exfiltrated_payloads: Record<string, string>;
  heat_profile: {
    layer: string;
    stego_risk: number;
    backdoor_risk: number;
    combined_risk: number;
  }[];
};

export async function fetchModels(): Promise<string[]> {
  const res = await fetch(`${API_BASE}/api/models`);
  if (!res.ok) throw new Error("Failed to load model list from the API.");
  const data = await res.json();
  return data.models as string[];
}

export async function fetchScan(modelName: string): Promise<ApiScanResponse> {
  const res = await fetch(`${API_BASE}/api/scan/${encodeURIComponent(modelName)}`);
  if (!res.ok) throw new Error(`Scan failed for ${modelName} (${res.status}).`);
  return res.json();
}

export async function uploadModel(file: File): Promise<{ filename: string; status: string }> {
  if (!file.name.endsWith(".pth")) {
    throw new Error("Only .pth files are accepted.");
  }
  const formData = new FormData();
  formData.append("file", file);

  const res = await fetch(`${API_BASE}/api/upload`, {
    method: "POST",
    body: formData,
  });
  if (!res.ok) {
    const detail = await res.json().catch(() => null);
    throw new Error(detail?.detail ?? `Upload failed (${res.status}).`);
  }
  return res.json();
}
