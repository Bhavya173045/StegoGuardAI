import os
import math
import torch
import numpy as np
from scipy import stats

def calculate_shannon_entropy(bits: np.ndarray) -> float:
    """Calculates Shannon Entropy for a 1D binary array. Value ranges from 0.0 (predictable) to 1.0 (random)."""
    if len(bits) == 0:
        return 0.0
    p1 = float(np.mean(bits))
    p0 = 1.0 - p1
    if p0 == 0 or p1 == 0:
        return 0.0
    return - (p0 * math.log2(p0) + p1 * math.log2(p1))

def analyze_tensor_stego_features(tensor: torch.Tensor) -> dict:
    """Extracts steganographic features from the LSB (Bit 0) of a float32 weight tensor."""
    # Convert tensor to float32 and view raw bit pattern as unsigned 32-bit integers
    weight_np = tensor.detach().cpu().numpy().astype(np.float32)
    view_uint32 = weight_np.view(np.uint32).flatten()
    
    # Extract Bit 0 (LSB of the mantissa)
    lsb_bits = view_uint32 & 1
    
    total_weights = len(lsb_bits)
    ones_count = int(np.sum(lsb_bits))
    zeros_count = total_weights - ones_count
    
    lsb_one_ratio = ones_count / total_weights if total_weights > 0 else 0.0
    entropy = calculate_shannon_entropy(lsb_bits)
    
    # Chi-Square Test against standard 50/50 uniform bit expectation
    expected = total_weights / 2.0
    chi2_stat, p_value = stats.chisquare([zeros_count, ones_count], f_exp=[expected, expected])
    
    return {
        "total_weights": total_weights,
        "lsb_one_ratio": round(lsb_one_ratio, 4),
        "entropy": round(entropy, 4),
        "chi2_p_value": round(float(p_value), 6)
    }

def scan_model_weights(model_path: str) -> dict:
    """Loads a PyTorch model state_dict and scans weight tensors for steganographic anomalies."""
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"File not found: {model_path}")
        
    state_dict = torch.load(model_path, map_location="cpu")
    layer_results = {}
    
    for layer_name, tensor in state_dict.items():
        # Scan weight layers with at least 100 parameters
        if "weight" in layer_name and tensor.numel() >= 100:
            stats_dict = analyze_tensor_stego_features(tensor)
            layer_results[layer_name] = stats_dict
            
    return layer_results

if __name__ == "__main__":
    dataset_dir = "dataset"
    models_to_scan = [
        "model_clean.pth",
        "model_tampered_small_seq.pth",
        "model_tampered_large_seq.pth",
        "model_tampered_large_scattered.pth"
    ]

    print("=" * 85)
    print(" STEGANOGRAPHIC MALWARE SCANNER - TENSOR LAYER RESULTS")
    print("=" * 85)

    for model_name in models_to_scan:
        path = os.path.join(dataset_dir, model_name)
        print(f"\n SCANNING FILE: {model_name}")
        print("-" * 75)
        
        results = scan_model_weights(path)
        for layer, metrics in results.items():
            print(f" Layer: {layer:<15} | Weights: {metrics['total_weights']:<6} | "
                  f"LSB-1 Ratio: {metrics['lsb_one_ratio']:<6} | "
                  f"Entropy: {metrics['entropy']:<6} | Chi2 p-val: {metrics['chi2_p_value']}")