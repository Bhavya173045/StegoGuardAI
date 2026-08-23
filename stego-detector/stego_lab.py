import torch
import numpy as np

def text_to_bits(text: str) -> list:
    """Converts an ASCII string payload into a list of bits (0s and 1s)."""
    bits = []
    for char in text:
        bin_val = bin(ord(char))[2:].zfill(8)
        bits.extend([int(b) for b in bin_val])
    return bits

def inject_lsb_payload(tensor: torch.Tensor, payload_text: str) -> torch.Tensor:
    """Injects a text payload sequentially into the least significant bit (LSB)."""
    weight_np = tensor.detach().cpu().numpy().astype(np.float32)
    view_uint32 = weight_np.view(np.uint32).flatten().copy()

    bits = text_to_bits(payload_text)
    payload_len = len(bits)

    if payload_len > len(view_uint32):
        raise ValueError(f"Payload too large! Need {payload_len} weights, but layer only has {len(view_uint32)}.")

    for i in range(payload_len):
        # 0xFFFFFFFE safely zeroes out bit 0 in uint32 without negative overflow
        view_uint32[i] = (view_uint32[i] & np.uint32(0xFFFFFFFE)) | np.uint32(bits[i])

    modified_np = view_uint32.view(np.float32).reshape(weight_np.shape)
    return torch.from_numpy(modified_np)