import os
import torch
import numpy as np

def extract_lsb_bytes(tensor: torch.Tensor, max_bytes: int = 128) -> str:
    """
    Reads the LSB bit stream from a weight tensor and converts groups 
    of 8 bits back into human-readable ASCII text.
    """
    weight_np = tensor.detach().cpu().numpy().astype(np.float32)
    view_uint32 = weight_np.view(np.uint32).flatten()
    lsb_bits = view_uint32 & 1

    extracted_bytes = bytearray()
    
    # Process bits in groups of 8 (1 byte = 8 bits)
    for i in range(0, min(len(lsb_bits), max_bytes * 8), 8):
        byte_bits = lsb_bits[i : i + 8]
        if len(byte_bits) < 8:
            break
        
        # Convert 8 binary bits back to an integer byte value
        byte_val = 0
        for b in byte_bits:
            byte_val = (byte_val << 1) | int(b)
        
        # Stop at null terminator or unprintable garbage bytes
        if byte_val == 0:
            break
        extracted_bytes.append(byte_val)

    # Decode bytes to ASCII string, replacing unprintable characters
    try:
        decoded_str = extracted_bytes.decode("ascii", errors="replace")
        return decoded_str
    except Exception:
        return "<Unable to parse ASCII string>"

def inspect_and_reconstruct_payload(model_path: str) -> dict:
    """Scans flagged layers in a model file and attempts to reconstruct hidden payloads."""
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"File not found: {model_path}")
        
    state_dict = torch.load(model_path, map_location="cpu")
    extracted_payloads = {}

    for layer_name, tensor in state_dict.items():
        if "weight" in layer_name and tensor.numel() >= 100:
            payload_sample = extract_lsb_bytes(tensor)
            
            # Filter out non-printable baseline noise by looking for printable ASCII sequences
            printable_ratio = sum(1 for c in payload_sample if 32 <= ord(c) <= 126) / max(1, len(payload_sample))
            
            if len(payload_sample) >= 8 and printable_ratio > 0.70:
                extracted_payloads[layer_name] = payload_sample

    return extracted_payloads

if __name__ == "__main__":
    dataset_dir = "dataset"
    models_to_inspect = [
        "model_clean.pth",
        "model_tampered_small_seq.pth",
        "model_tampered_large_seq.pth"
    ]

    print("=" * 85)
    print(" STEGANOGRAPHIC PAYLOAD RECONSTRUCTION ENGINE")
    print("=" * 85)

    for m in models_to_inspect:
        path = os.path.join(dataset_dir, m)
        print(f"\n INSPECTING FILE: {m}")
        print("-" * 75)
        
        payloads = inspect_and_reconstruct_payload(path)
        if payloads:
            for layer, string_data in payloads.items():
                print(f" [!] EXFILTRATED PAYLOAD FOUND in '{layer}':")
                print(f"     \"{string_data}\"")
        else:
            print(" [✓] No readable ASCII payloads reconstructed.")