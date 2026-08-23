import os
import hashlib
import json
import streamlit as st
import torch
import numpy as np

from inspector import evaluate_model_security
from extractor import inspect_and_reconstruct_payload
from backdoor_inspector import analyze_backdoor_correlations
from heatmap_visualizer import build_layer_risk_profile, render_heat_strip

st.set_page_config(
    page_title="StegoGuard AI - Model Security Inspector",
    layout="wide"
)

def calculate_file_hash(filepath):
    sha256_hash = hashlib.sha256()
    with open(filepath, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def classify_severity(score: float) -> dict:
    """
    Buckets a 0-100 combined risk score into a severity level, instead of a
    flat binary PASS/FAIL. A 71% and a 99% both currently render as "FAIL" --
    this gives judges/reviewers a sense of how confident the verdict is,
    without changing any underlying detection logic or thresholds.
    """
    if score >= 90.0:
        return {"label": "CRITICAL", "emoji": "🔴", "streamlit_type": "error"}
    elif score >= 70.0:
        return {"label": "HIGH", "emoji": "🟠", "streamlit_type": "error"}
    elif score >= 40.0:
        return {"label": "MEDIUM", "emoji": "🟡", "streamlit_type": "warning"}
    elif score > 0.0:
        return {"label": "LOW", "emoji": "🟢", "streamlit_type": "info"}
    else:
        return {"label": "NONE", "emoji": "✅", "streamlit_type": "success"}

def sanitize_and_clean_model(model_path, output_path):
    state_dict = torch.load(model_path, map_location="cpu")
    cleaned_dict = {}
    for name, tensor in state_dict.items():
        if "weight" in name and tensor.dtype == torch.float32:
            weight_np = tensor.detach().cpu().numpy()
            view_uint32 = weight_np.view(np.uint32)
            # Clear the Least Significant Bit (LSB bit 0)
            view_uint32 &= ~np.uint32(1)
            cleaned_dict[name] = torch.from_numpy(weight_np)
        else:
            cleaned_dict[name] = tensor
    torch.save(cleaned_dict, output_path)

st.title("StegoGuard AI: Enterprise Model Security Dashboard")
st.markdown("**AI Supply-Chain Threat Inspector**: Scan PyTorch `.pth` files for steganographic malware, exfiltration payloads, and neural backdoor triggers.")

dataset_dir = "dataset"
available_files = [f for f in os.listdir(dataset_dir) if f.endswith(".pth")] if os.path.exists(dataset_dir) else []

st.sidebar.header("Model Intake")
selected_file = st.sidebar.selectbox("Select model artifact from supply chain:", available_files)

if st.sidebar.button("Run Full Security Audit", type="primary"):
    if selected_file:
        model_path = os.path.join(dataset_dir, selected_file)
        file_sha256 = calculate_file_hash(model_path)
        
        with st.spinner(f"Performing multi-layer security inspection on {selected_file}..."):
            stego_report = evaluate_model_security(model_path)
            extracted_payloads = inspect_and_reconstruct_payload(model_path)
            backdoor_report = analyze_backdoor_correlations(model_path)

        # Combined Risk Calculation
        stego_risk = stego_report["overall_risk_score"]
        backdoor_risk = backdoor_report["backdoor_risk_score"]
        combined_risk = max(stego_risk, backdoor_risk)

        st.divider()

        # Metrics Overview
        col1, col2, col3, col4 = st.columns(4)
        severity = classify_severity(combined_risk)

        col1.metric("Target Model", stego_report["model_file"])
        col2.metric("Stego Risk Score", f"{stego_risk}%")
        col3.metric("Backdoor Trigger Risk", f"{backdoor_risk}%")
        col4.metric("Combined Audit Verdict", f"{severity['emoji']} {severity['label']}")

        getattr(st, severity["streamlit_type"])(
            f"**Severity: {severity['label']}** — Combined risk score {combined_risk}%. "
            f"{'Immediate rejection recommended.' if severity['label'] in ('CRITICAL', 'HIGH') else ''}"
            f"{'Flagged for manual review.' if severity['label'] == 'MEDIUM' else ''}"
            f"{'Minor anomaly, likely benign but logged.' if severity['label'] == 'LOW' else ''}"
            f"{'No anomalies detected.' if severity['label'] == 'NONE' else ''}"
        )

        st.divider()

        # Dashboard Tabs
        tab1, tab2, tab3, tab4, tab5 = st.tabs([
            "Stego & Weight Anomalies", 
            " Exfiltrated Payloads", 
            " Backdoor & Trojan Analysis",
            " Supply-Chain Audit Certificate",
            " Heat Wave Visualizer"
        ])

        with tab1:
            st.subheader("Layer-Level Steganography Diagnostics")
            if stego_report["flagged_layers"]:
                for flag in stego_report["flagged_layers"]:
                    st.error(f"**Layer:** `{flag['layer']}` | **Risk Rating:** {flag['risk']}%")
                    st.caption(f"**Trigger Reason:** {flag['reason']}")
            else:
                st.success("Clean Tensor Integrity: No abnormal LSB entropy or distribution shifts detected.")

        with tab2:
            st.subheader("Reconstructed Exfiltration Strings")
            if extracted_payloads:
                for layer_name, payload_text in extracted_payloads.items():
                    st.warning(f"Exfiltrated payload found in layer **`{layer_name}`**:")
                    st.code(payload_text, language="text")
            else:
                st.info("No readable ASCII text or command strings were recovered from tensor LSB channels.")

        with tab3:
            st.subheader("Neural Trojan & Parameter Saturation Analysis")
            st.write(f"**Total Layers Analyzed:** {backdoor_report['total_layers_analyzed']}")
            if backdoor_report["anomalous_layers"]:
                for layer_info in backdoor_report["anomalous_layers"]:
                    st.warning(f"**Layer:** `{layer_info['layer']}` - {layer_info['finding']}")
                    st.caption(f"Zero Ratio: {layer_info['zero_ratio']} | Outlier Ratio: {layer_info['outlier_ratio']}")
            else:
                st.success("No abnormal layer variance or saturating parameter anomalies detected.")

            if backdoor_report.get("cross_layer_anomalies"):
                st.divider()
                st.subheader("Cross-Layer Correlation Outliers")
                st.caption("Layers whose weight distribution deviates sharply from the rest of THIS model's own layers.")
                for flag in backdoor_report["cross_layer_anomalies"]:
                    st.warning(f"**Layer:** `{flag['layer']}` - {flag['finding']}")
                    st.caption(f"z(mean vs model): {flag['z_mean_vs_model']} | z(std vs model): {flag['z_std_vs_model']}")

        with tab4:
            st.subheader("Enterprise Supply-Chain Audit Summary")
            
            audit_data = {
                "model_name": selected_file,
                "sha256_checksum": file_sha256,
                "stego_risk_score": f"{stego_risk}%",
                "backdoor_risk_score": f"{backdoor_risk}%",
                "combined_risk_score": f"{combined_risk}%",
                "severity_level": severity["label"],
                "compliance_status": "REJECTED (FAIL)" if combined_risk >= 70.0 else "APPROVED (PASS)",
                "audit_timestamp": "2026-08-13"
            }
            
            st.json(audit_data)
            st.download_button(
                label="Download JSON Security Audit Certificate",
                data=json.dumps(audit_data, indent=2),
                file_name=f"audit_report_{selected_file}.json",
                mime="application/json"
            )

            st.divider()
            st.subheader("Remediation: 1-Click Model Sanitizer")
            st.write("Zero out suspicious Least Significant Bits (LSB) across all layers while preserving neural network model parameters.")
            
            sanitized_filename = f"sanitized_{selected_file}"
            sanitized_path = os.path.join(dataset_dir, sanitized_filename)
            
            if st.button("Sanitize & Repair Model Artifact", type="secondary"):
                sanitize_and_clean_model(model_path, sanitized_path)
                st.success(f"Model successfully sanitized and saved as `{sanitized_filename}`! Re-run the scan on the sanitized file to verify 0.0% Risk.")

        with tab5:
            st.subheader("Per-Layer Risk Heat Strip")
            st.write("Every eligible layer's steganography and backdoor risk score, at a glance — including layers that didn't cross the flagging threshold, so you can spot slow-building anomalies before they trip an alert.")
            
            profile = build_layer_risk_profile(model_path)
            fig = render_heat_strip(profile)
            
            if fig:
                st.plotly_chart(fig, use_container_width=True)
                with st.expander("Raw per-layer risk values"):
                    st.table(profile)
            else:
                st.info("No eligible layers (needs ≥100 params) found to visualize.")