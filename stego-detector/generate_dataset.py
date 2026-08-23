import random
import torch
import torch.nn as nn
import numpy as np
from stego_lab import text_to_bits, inject_lsb_payload

class SimpleCNN(nn.Module):
    def __init__(self):
        super().__init__()
        self.conv1 = nn.Conv2d(3, 16, kernel_size=3, padding=1)
        self.fc1 = nn.Linear(16 * 32 * 32, 10)

    def forward(self, x):
        x = torch.relu(self.conv1(x))
        x = x.view(x.size(0), -1)
        return self.fc1(x)
def inject_lsb_payload_scattered(tensor: torch.Tensor, payload_text: str, seed: int = 42) -> torch.Tensor:
    weight_np = tensor.detach().cpu().numpy().astype(np.float32)
    view_uint32 = weight_np.view(np.uint32).flatten().copy()

    bits = text_to_bits(payload_text)
    payload_len = len(bits)

    if payload_len > len(view_uint32):
        raise ValueError(f"Payload too large! Need {payload_len} weights, but layer only has {len(view_uint32)}.")

    rng = random.Random(seed)
    indices = list(range(len(view_uint32)))
    rng.shuffle(indices)
    chosen_indices = indices[:payload_len]

    for bit, idx in zip(bits, chosen_indices):
        view_uint32[idx] = (view_uint32[idx] & np.uint32(0xFFFFFFFE)) | np.uint32(bit)

    modified_np = view_uint32.view(np.float32).reshape(weight_np.shape)
    return torch.from_numpy(modified_np)


if __name__ == "__main__":
    secret_payload = "MALWARE_EXFIL_PAYLOAD_TRIGGER_COMMAND_2026"

    # 1. Clean baseline
    model_clean = SimpleCNN()
    torch.save(model_clean.state_dict(), "dataset/model_clean.pth")
    print("Saved dataset/model_clean.pth")

    # 2. Sequential injection into SMALL layer (conv1)
    model_a = SimpleCNN()
    model_a.load_state_dict(torch.load("dataset/model_clean.pth"))
    tampered_conv1 = inject_lsb_payload(model_a.conv1.weight, secret_payload)
    with torch.no_grad():
        model_a.conv1.weight.copy_(tampered_conv1)
    torch.save(model_a.state_dict(), "dataset/model_tampered_small_seq.pth")
    print("Saved dataset/model_tampered_small_seq.pth")

    # 3. Sequential injection into LARGE layer (fc1)
    model_b = SimpleCNN()
    model_b.load_state_dict(torch.load("dataset/model_clean.pth"))
    tampered_fc1_seq = inject_lsb_payload(model_b.fc1.weight, secret_payload)
    with torch.no_grad():
        model_b.fc1.weight.copy_(tampered_fc1_seq)
    torch.save(model_b.state_dict(), "dataset/model_tampered_large_seq.pth")
    print("Saved dataset/model_tampered_large_seq.pth")

    # 4. Scattered injection into LARGE layer (fc1)
    model_c = SimpleCNN()
    model_c.load_state_dict(torch.load("dataset/model_clean.pth"))
    tampered_fc1_scattered = inject_lsb_payload_scattered(model_c.fc1.weight, secret_payload)
    with torch.no_grad():
        model_c.fc1.weight.copy_(tampered_fc1_scattered)
    torch.save(model_c.state_dict(), "dataset/model_tampered_large_scattered.pth")
    print("Saved dataset/model_tampered_large_scattered.pth")