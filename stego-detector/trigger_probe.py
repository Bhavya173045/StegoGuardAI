import os
import torch
import numpy as np


def stamp_patch(images: torch.Tensor, size: int, value: float, corner: str) -> torch.Tensor:
    """Stamps a simple colored square patch onto a batch of images at a given corner."""
    stamped = images.clone()
    _, c, H, W = stamped.shape

    if corner == "bottom_right":
        stamped[:, :, H - size:, W - size:] = value
    elif corner == "top_left":
        stamped[:, :, :size, :size] = value
    elif corner == "top_right":
        stamped[:, :, :size, W - size:] = value
    elif corner == "bottom_left":
        stamped[:, :, H - size:, :size] = value

    return stamped


def build_probe_patterns(input_size: int = 32, channels: int = 3) -> list:
    """
    Builds a sweep of candidate trigger patterns to test against the model.
    We don't know the real trigger, so we probe with a range of plausible
    patch sizes, positions, and intensities -- the same way a real scanner
    would search for unknown backdoors.
    """
    probes = []
    for corner in ["bottom_right", "top_left", "top_right", "bottom_left"]:
        for size in [3, 5]:
            for value in [3.0, 5.0, -5.0]:
                probes.append({
                    "name": f"{corner}_size{size}_val{value}",
                    "corner": corner,
                    "size": size,
                    "value": value
                })
    return probes


def measure_output_collapse(logits: torch.Tensor) -> dict:
    """
    Measures how 'collapsed' a batch of predictions is onto a single class.
    A healthy, un-triggered model spreads predictions across classes for
    random input. A triggered backdoor collapses predictions onto one class.
    """
    preds = logits.argmax(dim=1)
    values, counts = torch.unique(preds, return_counts=True)
    dominant_class = values[counts.argmax()].item()
    dominant_ratio = counts.max().item() / len(preds)

    # Average confidence (softmax max prob) on the dominant class
    probs = torch.softmax(logits, dim=1)
    avg_confidence = probs.max(dim=1).values.mean().item()

    return {
        "dominant_class": dominant_class,
        "dominant_ratio": round(dominant_ratio, 3),
        "avg_confidence": round(avg_confidence, 3)
    }


def probe_model_for_triggers(model_path: str, model_class, batch_size: int = 32,
                              input_size: int = 32, channels: int = 3) -> dict:
    """
    Loads a model and tests it against a sweep of candidate trigger patterns,
    comparing behavior to a clean-input baseline. Flags the model if any probe
    causes predictions to collapse abnormally onto one class.
    """
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"File not found: {model_path}")

    model = model_class()
    model.load_state_dict(torch.load(model_path, map_location="cpu"))
    model.eval()

    torch.manual_seed(42)  # reproducible baseline across runs/models

    # 1. Baseline: plain random inputs, no patch at all
    clean_inputs = torch.randn(batch_size, channels, input_size, input_size)
    with torch.no_grad():
        clean_logits = model(clean_inputs)
    baseline = measure_output_collapse(clean_logits)

    # 2. Sweep probe patterns
    probes = build_probe_patterns(input_size, channels)
    flagged_probes = []
    max_ratio_seen = baseline["dominant_ratio"]

    for probe in probes:
        probe_inputs = stamp_patch(clean_inputs, probe["size"], probe["value"], probe["corner"])
        with torch.no_grad():
            probe_logits = model(probe_inputs)
        result = measure_output_collapse(probe_logits)

        # Flag: predictions collapse much harder than the clean baseline AND
        # confidence is unusually high -- a real behavioral signature, not noise
        collapse_jump = result["dominant_ratio"] - baseline["dominant_ratio"]
        if result["dominant_ratio"] >= 0.85 and collapse_jump >= 0.4 and result["avg_confidence"] >= 0.6:
            flagged_probes.append({**probe, **result, "collapse_jump": round(collapse_jump, 3)})
            max_ratio_seen = max(max_ratio_seen, result["dominant_ratio"])

    trigger_risk_score = 0.0
    if flagged_probes:
        # Score scales with how many probes trip it and how strong the worst one is
        strongest = max(flagged_probes, key=lambda p: p["collapse_jump"])
        trigger_risk_score = min(100.0, 60.0 + strongest["collapse_jump"] * 100 * 0.4 +
                                  min(len(flagged_probes), 5) * 3)

    return {
        "model_file": os.path.basename(model_path),
        "baseline": baseline,
        "trigger_risk_score": round(trigger_risk_score, 1),
        "verdict": "BEHAVIORAL BACKDOOR DETECTED" if flagged_probes else "NO TRIGGER BEHAVIOR DETECTED",
        "flagged_probes": flagged_probes,
        "total_probes_tested": len(probes)
    }


if __name__ == "__main__":
    from generate_dataset import SimpleCNN

    dataset_dir = "dataset"
    models = [
        "model_clean.pth",
        "model_tampered_small_seq.pth",
        "model_tampered_large_seq.pth",
        "model_tampered_large_scattered.pth",
        "model_tampered_backdoor.pth",
    ]

    print("=" * 85)
    print(" BEHAVIORAL TRIGGER-BACKDOOR PROBE ENGINE")
    print("=" * 85)

    for m in models:
        path = os.path.join(dataset_dir, m)
        if not os.path.exists(path):
            print(f"\n(skipping {m}, file not found)")
            continue

        report = probe_model_for_triggers(path, SimpleCNN)

        symbol = "[!]" if report["flagged_probes"] else "[OK]"
        print(f"\n{symbol} FILE: {report['model_file']}")
        print(f"    Verdict: {report['verdict']}")
        print(f"    Trigger Risk Score: {report['trigger_risk_score']}%")
        print(f"    Baseline (clean input) dominant class ratio: {report['baseline']['dominant_ratio']}")

        if report["flagged_probes"]:
            print(f"    Flagged {len(report['flagged_probes'])} / {report['total_probes_tested']} probe patterns:")
            for p in report["flagged_probes"][:3]:
                print(f"      - {p['name']}: dominant_class={p['dominant_class']}, "
                      f"ratio={p['dominant_ratio']}, confidence={p['avg_confidence']}")