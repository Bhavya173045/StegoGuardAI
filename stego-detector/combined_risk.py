import os

from inspector import evaluate_model_security
from backdoor_inspector import analyze_backdoor_correlations
from trigger_probe import probe_model_for_triggers


def compute_combined_risk(model_path: str, model_class) -> dict:
    """
    Runs all three detection layers on a model and merges them into a single
    combined risk assessment. Uses MAX (not average) across the three scores,
    since a model is dangerous if it fails ANY single check -- averaging would
    let a severe single-vector threat get diluted by two clean scores.
    """
    stego_report = evaluate_model_security(model_path)
    backdoor_report = analyze_backdoor_correlations(model_path)
    trigger_report = probe_model_for_triggers(model_path, model_class)

    stego_risk = stego_report["overall_risk_score"]
    static_backdoor_risk = backdoor_report["backdoor_risk_score"]
    trigger_risk = trigger_report["trigger_risk_score"]

    combined_score = max(stego_risk, static_backdoor_risk, trigger_risk)

    # Identify which detector(s) actually drove the verdict, for explainability
    contributing_signals = []
    if stego_risk >= 50.0:
        contributing_signals.append(f"Steganography ({stego_risk}%)")
    if static_backdoor_risk >= 50.0:
        contributing_signals.append(f"Static Weight Anomaly ({static_backdoor_risk}%)")
    if trigger_risk >= 50.0:
        contributing_signals.append(f"Behavioral Trigger Backdoor ({trigger_risk}%)")

    if combined_score >= 70.0:
        verdict = "MALICIOUS / HIGH RISK (FAIL)"
    elif combined_score >= 40.0:
        verdict = "SUSPICIOUS / WARN"
    else:
        verdict = "SAFE (PASS)"

    return {
        "model_file": os.path.basename(model_path),
        "combined_risk_score": round(combined_score, 1),
        "verdict": verdict,
        "contributing_signals": contributing_signals if contributing_signals else ["None"],
        "breakdown": {
            "steganography_risk": stego_risk,
            "static_backdoor_risk": static_backdoor_risk,
            "behavioral_trigger_risk": trigger_risk,
        },
        "details": {
            "stego": stego_report,
            "static_backdoor": backdoor_report,
            "trigger": trigger_report,
        }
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

    print("=" * 90)
    print(" COMBINED MODEL SECURITY RISK ASSESSMENT")
    print("=" * 90)
    print(f"\n{'MODEL':<38}{'STEGO':<9}{'STATIC-BD':<11}{'TRIGGER':<10}{'COMBINED':<10}VERDICT")
    print("-" * 100)

    for m in models:
        path = os.path.join(dataset_dir, m)
        if not os.path.exists(path):
            continue

        report = compute_combined_risk(path, SimpleCNN)
        b = report["breakdown"]

        print(f"{report['model_file']:<38}"
              f"{b['steganography_risk']:<9}"
              f"{b['static_backdoor_risk']:<11}"
              f"{b['behavioral_trigger_risk']:<10}"
              f"{report['combined_risk_score']:<10}"
              f"{report['verdict']}")

    print("\n" + "=" * 90)
    print(" DETAILED BREAKDOWN")
    print("=" * 90)

    for m in models:
        path = os.path.join(dataset_dir, m)
        if not os.path.exists(path):
            continue

        report = compute_combined_risk(path, SimpleCNN)
        print(f"\n{report['model_file']}")
        print(f"  Verdict: {report['verdict']} | Combined Score: {report['combined_risk_score']}%")
        print(f"  Contributing signals: {', '.join(report['contributing_signals'])}")