import type { ApiScanResponse } from "./api";
import type { Block, ModelReport, Severity } from "./stego-models";

/**
 * Converts a live api.py scan response into the ModelReport shape the
 * existing UI components (Heatmap, DetailTabs) already render. This keeps
 * those components unchanged -- only the data source changes, not the
 * presentation layer.
 *
 * Note: the backend currently returns ONE risk score per layer (not
 * sub-divided "blocks"), so each layer becomes exactly one block here. A
 * model with more layers (e.g. a transformer) will naturally render more
 * cells in the heat map -- this is intentionally data-driven rather than
 * padded to a fixed count.
 */
export function adaptScanResponse(res: ApiScanResponse): ModelReport {
  const blocks: Block[] = res.heat_profile.map((l, i) => ({
    id: i + 1,
    layer: l.layer,
    entropy: 0, // not returned by the backend today; heatmap tooltip omits it
    risk: l.combined_risk,
  }));

  const saturation = res.backdoor.anomalous_layers.map((f) => ({
    layer: f.layer,
    risk: Math.round(Math.max(f.zero_ratio, f.outlier_ratio) * 100 * 10) / 10,
    reason: f.finding,
  }));

  const crossLayer = res.backdoor.cross_layer_anomalies.map((f) => ({
    layer: f.layer,
    risk: Math.min(99, Math.max(f.z_mean_vs_model, f.z_std_vs_model) * 20),
    reason: f.finding,
  }));

  return {
    file: res.model_file,
    sha256: res.sha256,
    stego: res.breakdown.steganography_risk,
    backdoor: res.breakdown.backdoor_risk,
    combined: res.combined_risk_score,
    severity: res.severity.label as Severity,
    scanned: new Date().toISOString().replace("T", " ").slice(0, 16) + " UTC",
    blocks,
    anomalies: res.stego.flagged_layers,
    saturation,
    crossLayer,
    payloads: Object.values(res.exfiltrated_payloads),
    signals: res.contributing_signals,
  };
}
