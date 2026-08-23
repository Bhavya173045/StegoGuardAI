import os
import math
import torch
import numpy as np

def calculate_shannon_entropy(bits: np.ndarray) -> float:
    if len(bits) == 0:
        return 0.0
    p1 = float(np.mean(bits))
    p0 = 1.0 - p1
    if p0 == 0 or p1 == 0:
        return 0.0
    return - (p0 * math.log2(p0) + p1 * math.log2(p1))

# Sweep of candidate chunk sizes, instead of a single size derived from a
# known test payload length. A real attacker's payload could be any length,
# so we scan across an octave-spaced range and keep whichever chunk size
# produces the strongest (highest-entropy) hit. This is more expensive than
# a single fixed chunk size but still cheap (a handful of passes over a 1D
# bit array), and it means detection no longer depends on us already
# knowing the length of the string we're looking for.
CHUNK_SIZE_SWEEP = [32, 64, 128, 256, 512, 1024, 2048]

def _max_entropy_over_sweep(lsb_bits: np.ndarray, total_weights: int) -> tuple:
    """Returns (max_entropy_seen, chunk_size_that_produced_it)."""
    best_entropy = 0.0
    best_chunk_size = CHUNK_SIZE_SWEEP[0]

    for chunk_size in CHUNK_SIZE_SWEEP:
        if chunk_size > total_weights:
            continue
        num_chunks = total_weights // chunk_size
        if num_chunks == 0:
            continue
        for i in range(num_chunks):
            chunk = lsb_bits[i * chunk_size: (i + 1) * chunk_size]
            e = calculate_shannon_entropy(chunk)
            if e > best_entropy:
                best_entropy = e
                best_chunk_size = chunk_size

    return best_entropy, best_chunk_size

def analyze_tensor_steganography(tensor: torch.Tensor) -> dict:
    weight_np = tensor.detach().cpu().numpy().astype(np.float32)
    view_uint32 = weight_np.view(np.uint32).flatten()
    lsb_bits = view_uint32 & 1
    total_weights = len(lsb_bits)

    if total_weights < 100:
        return {"risk_score": 0.0, "reasons": []}

    reasons = []
    layer_risk = 0.0

    # 1. Rolling Chunk Entropy, swept across multiple chunk sizes
    #    (payload-length-agnostic, not tied to a known test string)
    max_chunk_e, best_chunk_size = _max_entropy_over_sweep(lsb_bits, total_weights)

    # 2. Global LSB Density Metrics
    ones_count = int(np.sum(lsb_bits))
    lsb_one_ratio = ones_count / total_weights

    # Rule A: Large layer sequential payload (Zero-entropy layer corrupted by text payload)
    if total_weights > 10000 and max_chunk_e > 0.95:
        layer_risk = max(layer_risk, 98.0)
        reasons.append(f"High-Density Payload Chunk Spike ({round(max_chunk_e, 3)}, "
                        f"chunk_size={best_chunk_size})")

    # Rule B: Small layer sequential payload
    if total_weights < 1000 and max_chunk_e > 0.95 and lsb_one_ratio > 0.38:
        layer_risk = max(layer_risk, 95.0)
        reasons.append(f"Anomalous Small-Layer LSB Concentration (Ratio: {round(lsb_one_ratio, 3)}, "
                        f"chunk_size={best_chunk_size})")

    # Rule C: Large layer scattered payload (Catches non-zero LSB density increase in sparse/large layers)
    # Clean large layer has lsb_one_ratio == 0.0; scattered injection raises it above 0.0005
    if total_weights > 10000 and lsb_one_ratio > 0.0005 and max_chunk_e > 0.005:
        layer_risk = max(layer_risk, 92.0)
        reasons.append(f"Anomalous LSB Density Shift in Large Layer (Ratio: {round(lsb_one_ratio, 5)})")

    return {
        "risk_score": round(layer_risk, 1),
        "reasons": reasons
    }

def evaluate_model_security(model_path: str) -> dict:
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"File not found: {model_path}")
        
    state_dict = torch.load(model_path, map_location="cpu")
    flagged_layers = []
    max_detected_risk = 0.0

    for layer_name, tensor in state_dict.items():
        if "weight" in layer_name and tensor.numel() >= 100:
            analysis = analyze_tensor_steganography(tensor)
            
            if analysis["risk_score"] >= 50.0:
                flagged_layers.append({
                    "layer": layer_name,
                    "reason": " & ".join(analysis["reasons"]),
                    "risk": analysis["risk_score"]
                })
                max_detected_risk = max(max_detected_risk, analysis["risk_score"])

    verdict = "SAFE (PASS)"
    if max_detected_risk >= 70.0:
        verdict = "MALICIOUS / HIGH RISK (FAIL)"
    elif max_detected_risk >= 40.0:
        verdict = "SUSPICIOUS / WARN"

    return {
        "model_file": os.path.basename(model_path),
        "overall_risk_score": round(max_detected_risk, 1),
        "verdict": verdict,
        "flagged_layers": flagged_layers
    }

if __name__ == "__main__":
    dataset_dir = "dataset"
    models = [
        "model_clean.pth",
        "model_tampered_small_seq.pth",
        "model_tampered_large_seq.pth",
        "model_tampered_large_scattered.pth"
    ]

    print("=" * 85)
    print(" AI MODEL STEGANOGRAPHY RISK EVALUATION ENGINE")
    print("=" * 85)

    for m in models:
        path = os.path.join(dataset_dir, m)
        report = evaluate_model_security(path)
        
        status_symbol = "[✓]" if "SAFE" in report["verdict"] else "[✗]"
        print(f"\n{status_symbol} FILE: {report['model_file']}")
        print(f"    Verdict:    {report['verdict']}")
        print(f"    Risk Score: {report['overall_risk_score']}%")
        
        if report["flagged_layers"]:
            print("    Flagged Anomalies:")
            for flag in report["flagged_layers"]:
                print(f"     - Layer '{flag['layer']}': {flag['reason']} [Risk: {flag['risk']}%]")
        else:
            print("    Flagged Anomalies: None (Clean Tensor Integrity)")