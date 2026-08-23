"""
StegoGuard AI - API layer

Wraps the existing detection pipeline (inspector, backdoor_inspector,
trigger_probe, extractor, heatmap_visualizer) behind a small REST API so a
frontend can drive live scans instead of hardcoded demo data.

Run with:
    pip install fastapi uvicorn python-multipart
    uvicorn api:app --reload --port 8000

All detection logic lives in the existing modules -- this file only
orchestrates calls and shapes JSON responses. No scoring logic is
duplicated here.
"""
import os
import hashlib
import shutil
from typing import Optional

from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from inspector import evaluate_model_security
from extractor import inspect_and_reconstruct_payload
from backdoor_inspector import analyze_backdoor_correlations
from trigger_probe import probe_model_for_triggers
from heatmap_visualizer import build_layer_risk_profile
from generate_dataset import SimpleCNN

DATASET_DIR = "dataset"

app = FastAPI(title="StegoGuard AI API", version="1.0.0")

# Allow the Lovable-hosted frontend (or local dev) to call this API.
# Tighten allow_origins to your actual frontend domain before production use.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def calculate_file_hash(filepath: str) -> str:
    sha256_hash = hashlib.sha256()
    with open(filepath, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


def classify_severity(score: float) -> dict:
    """Same bucketing used in the Streamlit dashboard -- kept in sync here
    so the API and the local app never disagree on a verdict label."""
    if score >= 90.0:
        return {"label": "CRITICAL", "emoji": "🔴"}
    elif score >= 70.0:
        return {"label": "HIGH", "emoji": "🟠"}
    elif score >= 40.0:
        return {"label": "MEDIUM", "emoji": "🟡"}
    elif score > 0.0:
        return {"label": "LOW", "emoji": "🟢"}
    else:
        return {"label": "NONE", "emoji": "✅"}


def _resolve_model_path(model_name: str) -> str:
    path = os.path.join(DATASET_DIR, model_name)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail=f"Model '{model_name}' not found in dataset directory.")
    return path


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/health")
def health_check():
    return {"status": "ok", "service": "StegoGuard AI API"}


@app.get("/api/models")
def list_models():
    """Returns every .pth model artifact available to scan."""
    if not os.path.exists(DATASET_DIR):
        return {"models": []}
    files = sorted(f for f in os.listdir(DATASET_DIR) if f.endswith(".pth"))
    return {"models": files}


@app.post("/api/upload")
async def upload_model(file: UploadFile = File(...)):
    """Accepts a new .pth model artifact and adds it to the intake directory."""
    if not file.filename.endswith(".pth"):
        raise HTTPException(status_code=400, detail="Only .pth files are accepted.")

    os.makedirs(DATASET_DIR, exist_ok=True)
    dest_path = os.path.join(DATASET_DIR, file.filename)

    with open(dest_path, "wb") as out_file:
        shutil.copyfileobj(file.file, out_file)

    return {"filename": file.filename, "status": "uploaded"}


@app.get("/api/scan/{model_name}")
def run_full_scan(model_name: str):
    """
    Runs the complete detection pipeline on a single model and returns one
    unified JSON report: steganography, backdoor/cross-layer, behavioral
    trigger probe, exfiltrated payloads, per-layer heat profile, and a
    single combined severity verdict.
    """
    model_path = _resolve_model_path(model_name)

    stego_report = evaluate_model_security(model_path)
    backdoor_report = analyze_backdoor_correlations(model_path)
    extracted_payloads = inspect_and_reconstruct_payload(model_path)
    heat_profile = build_layer_risk_profile(model_path)

    # Behavioral trigger probe currently only supports the SimpleCNN
    # architecture used across this dataset.
    try:
        trigger_report = probe_model_for_triggers(model_path, SimpleCNN)
        trigger_risk = trigger_report["trigger_risk_score"]
    except Exception:
        trigger_report = None
        trigger_risk = 0.0

    stego_risk = stego_report["overall_risk_score"]
    backdoor_risk = backdoor_report["backdoor_risk_score"]
    combined_risk = round(max(stego_risk, backdoor_risk, trigger_risk), 1)
    severity = classify_severity(combined_risk)

    contributing_signals = []
    if stego_risk >= 50.0:
        contributing_signals.append(f"Steganography ({stego_risk}%)")
    if backdoor_risk >= 50.0:
        contributing_signals.append(f"Static Backdoor / Weight Anomaly ({backdoor_risk}%)")
    if trigger_risk >= 50.0:
        contributing_signals.append(f"Behavioral Trigger Backdoor ({trigger_risk}%)")

    return {
        "model_file": os.path.basename(model_path),
        "sha256": calculate_file_hash(model_path),
        "combined_risk_score": combined_risk,
        "severity": severity,
        "contributing_signals": contributing_signals or ["None"],
        "breakdown": {
            "steganography_risk": stego_risk,
            "backdoor_risk": backdoor_risk,
            "trigger_risk": trigger_risk,
        },
        "stego": stego_report,
        "backdoor": backdoor_report,
        "trigger": trigger_report,
        "exfiltrated_payloads": extracted_payloads,
        "heat_profile": heat_profile,
    }


@app.post("/api/sanitize/{model_name}")
def sanitize_model(model_name: str):
    """Zeroes out suspicious LSBs across all weight layers and saves a cleaned copy."""
    import torch
    import numpy as np

    model_path = _resolve_model_path(model_name)
    output_name = f"sanitized_{model_name}"
    output_path = os.path.join(DATASET_DIR, output_name)

    state_dict = torch.load(model_path, map_location="cpu")
    cleaned_dict = {}
    for name, tensor in state_dict.items():
        if "weight" in name and tensor.dtype == torch.float32:
            weight_np = tensor.detach().cpu().numpy()
            view_uint32 = weight_np.view(np.uint32)
            view_uint32 &= ~np.uint32(1)
            cleaned_dict[name] = torch.from_numpy(weight_np)
        else:
            cleaned_dict[name] = tensor
    torch.save(cleaned_dict, output_path)

    return {"sanitized_file": output_name, "status": "sanitized"}
