import torch
import numpy as np
import plotly.graph_objects as go
from inspector import analyze_tensor_steganography
from backdoor_inspector import _per_layer_stats


def build_layer_risk_profile(model_path: str) -> list:
    """Computes stego + backdoor risk for every eligible layer, flagged or not."""
    state_dict = torch.load(model_path, map_location="cpu")
    backdoor_stats = {l["layer"]: l for l in _per_layer_stats(state_dict)}

    profile = []
    for layer_name, tensor in state_dict.items():
        if "weight" in layer_name and tensor.numel() >= 100:
            stego = analyze_tensor_steganography(tensor)

            bd = backdoor_stats.get(layer_name, {})
            bd_risk = 0.0
            if bd and (bd["zero_ratio"] > 0.85 or bd["outlier_ratio"] > 0.05):
                bd_risk = min(100.0, 100.0 * max(bd["zero_ratio"], bd["outlier_ratio"]))

            profile.append({
                "layer": layer_name,
                "stego_risk": stego["risk_score"],
                "backdoor_risk": round(bd_risk, 1),
                "combined_risk": round(max(stego["risk_score"], bd_risk), 1),
            })
    return profile


def render_heat_strip(profile: list):
    """Returns a Plotly figure: one row per risk type, one column per layer."""
    if not profile:
        return None

    layers = [p["layer"] for p in profile]
    stego_row = [p["stego_risk"] for p in profile]
    backdoor_row = [p["backdoor_risk"] for p in profile]
    combined_row = [p["combined_risk"] for p in profile]

    fig = go.Figure(data=go.Heatmap(
        z=[combined_row, backdoor_row, stego_row],
        x=layers,
        y=["Combined", "Backdoor", "Steganography"],
        colorscale=[
            [0.0, "#0b3d02"],   # cool green -- safe
            [0.4, "#f4d03f"],   # warming yellow -- watch
            [0.7, "#e67e22"],   # orange -- suspicious
            [1.0, "#c0392b"],   # hot red -- high risk
        ],
        zmin=0, zmax=100,
        colorbar=dict(title="Risk %"),
        hovertemplate="Layer: %{x}<br>%{y} risk: %{z}%<extra></extra>",
    ))
    fig.update_layout(
        title=" Heat Wave: Per-Layer Risk Overview",
        height=320,
        xaxis_tickangle=-30,
        margin=dict(l=80, r=20, t=50, b=100),
    )
    return fig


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
        profile = build_layer_risk_profile(path)
        print(f"\n{m}")
        for p in profile:
            print(f"  {p['layer']:<15} stego={p['stego_risk']:<6} "
                  f"backdoor={p['backdoor_risk']:<6} combined={p['combined_risk']}")