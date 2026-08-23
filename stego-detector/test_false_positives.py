
import os
import torch

from generate_dataset import SimpleCNN
from combined_risk import compute_combined_risk

NUM_CLEAN_MODELS = 5
OUTPUT_DIR = "dataset/fp_test"


def generate_clean_variants(n: int, out_dir: str) -> list:
    os.makedirs(out_dir, exist_ok=True)
    paths = []
    for seed in range(n):
        torch.manual_seed(seed)
        model = SimpleCNN()
        path = os.path.join(out_dir, f"model_clean_variant_{seed}.pth")
        torch.save(model.state_dict(), path)
        paths.append(path)
    return paths


def main():
    print("=" * 90)
    print(" FALSE-POSITIVE VALIDATION: multiple freshly-initialized CLEAN models")
    print("=" * 90)

    paths = generate_clean_variants(NUM_CLEAN_MODELS, OUTPUT_DIR)

    print(f"\n{'MODEL':<32}{'STEGO':<9}{'STATIC-BD':<11}{'TRIGGER':<10}{'COMBINED':<10}VERDICT")
    print("-" * 90)

    any_false_positive = False
    for path in paths:
        report = compute_combined_risk(path, SimpleCNN)
        b = report["breakdown"]
        print(f"{report['model_file']:<32}"
              f"{b['steganography_risk']:<9}"
              f"{b['static_backdoor_risk']:<11}"
              f"{b['behavioral_trigger_risk']:<10}"
              f"{report['combined_risk_score']:<10}"
              f"{report['verdict']}")

        if report["combined_risk_score"] >= 40.0:
            any_false_positive = True

    print("-" * 90)
    if any_false_positive:
        print("[!] At least one clean model scored >= 40%% -- investigate threshold "
              "tuning before presenting.")
    else:
        print(f"[OK] All {NUM_CLEAN_MODELS} freshly-initialized clean models scored "
              f"below the SUSPICIOUS threshold (40%%). No false positives observed.")


if __name__ == "__main__":
    main()