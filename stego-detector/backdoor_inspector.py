import torch
import numpy as np


def _per_layer_stats(state_dict) -> list:
    """First pass: collect summary statistics for every eligible layer so we
    can later compare layers *against each other*, not just in isolation."""
    layer_stats = []
    for layer_name, tensor in state_dict.items():
        if "weight" in layer_name and tensor.numel() >= 100:
            weights = tensor.detach().cpu().numpy().flatten().astype(np.float32)

            zero_weights = np.sum(np.abs(weights) < 1e-7)
            zero_ratio = zero_weights / len(weights)

            mean_val = np.mean(weights)
            std_val = np.std(weights)
            outliers = np.sum(np.abs(weights - mean_val) > (3 * std_val))
            outlier_ratio = outliers / len(weights)

            layer_stats.append({
                "layer": layer_name,
                "mean": float(mean_val),
                "std": float(std_val),
                "zero_ratio": float(zero_ratio),
                "outlier_ratio": float(outlier_ratio),
            })
    return layer_stats


def analyze_cross_layer_correlations(layer_stats: list, z_threshold: float = 2.5) -> list:
    
    if len(layer_stats) < 3:
        # Not enough layers in the model to build a meaningful population baseline
        return []

    means = np.array([l["mean"] for l in layer_stats])
    stds = np.array([l["std"] for l in layer_stats])

    pop_mean_of_means, pop_std_of_means = np.mean(means), np.std(means) + 1e-12
    pop_mean_of_stds, pop_std_of_stds = np.mean(stds), np.std(stds) + 1e-12

    flagged = []
    for l, m, s in zip(layer_stats, means, stds):
        z_mean = abs(m - pop_mean_of_means) / pop_std_of_means
        z_std = abs(s - pop_mean_of_stds) / pop_std_of_stds

        if z_mean > z_threshold or z_std > z_threshold:
            flagged.append({
                "layer": l["layer"],
                "z_mean_vs_model": round(float(z_mean), 2),
                "z_std_vs_model": round(float(z_std), 2),
                "finding": "Layer's weight distribution deviates sharply from "
                           "the rest of the model's layers (cross-layer outlier)"
            })
    return flagged


def analyze_backdoor_correlations(model_path: str) -> dict:

    state_dict = torch.load(model_path, map_location="cpu")

    layer_stats = _per_layer_stats(state_dict)
    total_layers_analyzed = len(layer_stats)

    # --- Existing per-layer check ---
    layer_correlations = []
    for l in layer_stats:
        if l["zero_ratio"] > 0.85 or l["outlier_ratio"] > 0.05:
            layer_correlations.append({
                "layer": l["layer"],
                "zero_ratio": round(l["zero_ratio"], 4),
                "outlier_ratio": round(l["outlier_ratio"], 4),
                "finding": "High weight saturation or parameter variance outlier spike"
            })

    cross_layer_flags = analyze_cross_layer_correlations(layer_stats)

   
    flagged_layer_names = {l["layer"] for l in layer_correlations} | \
                           {l["layer"] for l in cross_layer_flags}
    suspicious_neurons = len(flagged_layer_names)

    backdoor_risk = min(100.0, (suspicious_neurons / max(1, total_layers_analyzed)) * 100)

    return {
        "backdoor_risk_score": round(backdoor_risk, 1),
        "total_layers_analyzed": total_layers_analyzed,
        "anomalous_layers": layer_correlations,
        "cross_layer_anomalies": cross_layer_flags,
    }


if __name__ == "__main__":
    import os

    dataset_dir = "dataset"
    models = [
        "model_clean.pth",
        "model_tampered_small_seq.pth",
        "model_tampered_large_seq.pth",
        "model_tampered_large_scattered.pth",
        "model_tampered_backdoor.pth",
    ]

    for m in models:
        path = os.path.join(dataset_dir, m)
        if not os.path.exists(path):
            continue
        report = analyze_backdoor_correlations(path)
        print(f"\n{m}")
        print(f"  Backdoor risk: {report['backdoor_risk_score']}%  "
              f"({report['total_layers_analyzed']} layers analyzed)")
        if report["anomalous_layers"]:
            print(f"  Per-layer anomalies: {len(report['anomalous_layers'])}")
        if report["cross_layer_anomalies"]:
            print(f"  Cross-layer outliers: {len(report['cross_layer_anomalies'])}")
            for f in report["cross_layer_anomalies"]:
                print(f"    - {f['layer']}: z_mean={f['z_mean_vs_model']}, "
                      f"z_std={f['z_std_vs_model']}")