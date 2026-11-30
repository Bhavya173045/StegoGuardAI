# StegoGuard AI
### AI Model Security Analysis & Backdoor Detection

🔗 Live Website: https://stegoguard-ai.vercel.app/

StegoGuard AI is a full-stack AI security application designed to inspect neural network models for suspicious patterns, potential backdoor behavior, and structural anomalies.
The project combines a Python based detection engine with a web dashboard, allowing users to analyze model files, perform security checks, and review the results through an interactive interface.
The application focuses on making neural network security analysis more accessible, interpretable, and easier to integrate into a model inspection workflow.


## Overview

Deep learning models can contain hidden behaviors that may not be apparent during normal inference. A model may perform correctly on ordinary inputs while responding unexpectedly to specific trigger patterns.
StegoGuard AI explores this problem by examining model structures, statistical properties, and potential trigger-related behavior.
Rather than relying on a single detection technique, the system combines multiple inspection methods to identify suspicious indicators and provide a broader view of model integrity.

## Key Features

### 1. Neural Network Model Inspection
- Analyze supported PyTorch model files (`.pth`).
- Inspect model weights and internal parameter structures.
- Identify unusual patterns that may indicate suspicious modifications.
- Examine model characteristics across different layers.

### 2. Statistical Anomaly Detection
- Entropy-based analysis to examine the distribution of model weights.
- Chi-square statistical analysis to identify irregular patterns.
- Cross-layer anomaly analysis to compare characteristics between model layers.

These techniques help identify statistical deviations that may require further investigation.

### 3. Backdoor and Trigger Analysis
- Inspect models for potential backdoor-related behavior.
- Perform trigger-oriented security probes.
- Evaluate suspicious responses under different test conditions.
- Analyze potential anomalies across multiple model layers.

The trigger probing component includes 24 configured trigger probes for experimental model analysis.

### 4. Visual Security Analysis
- Dashboard-based presentation of inspection results.
- Visualization of suspicious patterns and layer-level findings.
- Structured results for easier interpretation.
- JSON-based output for programmatic inspection and reporting.

### 5. Full-Stack Integration
- FastAPI backend for model analysis and API communication.
- React-based frontend for user interaction.
- REST API integration between the frontend and detection engine.
- Separate frontend and backend deployments.

---

## System Architecture

StegoGuard AI is organized into two independent applications that communicate through HTTP API requests.

```text
                    USER
                     |
                     v
          StegoGuard AI Dashboard
             React / TypeScript
                     |
                     v
             FastAPI REST API
                     |
          +----------+----------+
          |          |          |
          v          v          v
       Model     Backdoor    Trigger
      Inspector  Inspector    Probes
          |          |          |
          +----------+----------+
                     |
                     v
          Security Analysis Results
                     |
                     v
             Dashboard / JSON
```

### Frontend

The frontend provides the interface for interacting with the security analysis system.

It includes the dashboard, model selection, security audit workflow, and presentation of analysis results.

**Technologies:** React, TypeScript, Vite, TanStack Start

### Backend

The backend exposes the existing detection modules through a FastAPI application.

It handles API requests, invokes the appropriate inspection components, and returns structured analysis results to the frontend.

**Technologies:** Python, FastAPI, Uvicorn

---

## Detection Pipeline

The model inspection workflow combines several analysis stages.

### 1. Model Loading

The selected model file is loaded for inspection using the supported model-loading workflow.

### 2. Weight Inspection

The system examines model parameters and weight distributions to identify unusual characteristics.

### 3. Statistical Analysis

Statistical techniques such as entropy and chi-square analysis are used to identify irregularities in the model's parameter distributions.

### 4. Cross-Layer Analysis

Model layers are examined for differences or suspicious patterns that may not be apparent when analyzing individual layers independently.

### 5. Trigger Probing

The trigger probing module evaluates the model using configured trigger-oriented test patterns to investigate potential abnormal behavior.

### 6. Result Generation

The detection components produce structured findings that can be displayed through the dashboard or returned as JSON responses.

---

## Project Structure

```text
StegoGuardAI/
│
├── stego-detector/
│   ├── api.py
│   ├── inspector.py
│   ├── backdoor_inspector.py
│   ├── trigger_probe.py
│   ├── heatmap_visualizer.py
│   ├── generate_dataset.py
│   ├── backdoor_lab.py
│   ├── requirements.txt
│   └── dataset/
│
├── StegoGuardAI_wired/
│   ├── src/
│   ├── public/
│   ├── package.json
│   ├── package-lock.json
│   └── ...
│
└── README.md
```

The backend and frontend are maintained separately so that the detection engine can operate independently of the dashboard.

---

## Technology Stack

| Component | Technology |
|---|---|
| Programming Language | Python |
| Backend Framework | FastAPI |
| API Server | Uvicorn |
| Frontend | React |
| Language | TypeScript |
| Build Tool | Vite |
| Application Framework | TanStack Start |
| Model Analysis | PyTorch |
| Data Analysis | NumPy |
| Statistical Inspection | Entropy, Chi-square |
| Communication | REST API |
| Frontend Hosting | Vercel |
| Backend Hosting | Render |
| Version Control | Git, GitHub |

---

## Getting Started

### Prerequisites

Install the following before running the project locally:

- Python 3.10 or compatible version required by the backend dependencies
- Node.js and npm
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/Bhavya173045/StegoGuardAI.git
```

Navigate to the project:

```bash
cd StegoGuardAI
```

### 2. Set Up the Backend

Open a terminal:

```powershell
cd stego-detector
```

Create a virtual environment:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install the required dependencies:

```powershell
pip install -r requirements.txt
```

Start the backend:

```powershell
python -m uvicorn api:app --reload --port 8000
```

The backend will run at:

```text
http://localhost:8000
```

API documentation:

```text
http://localhost:8000/docs
```

Health check:

```text
http://localhost:8000/api/health
```

### 3. Set Up the Frontend

Open a second terminal from the project root:

```powershell
cd StegoGuardAI_wired
```

Install frontend dependencies:

```powershell
npm install
```

Start the development server:

```powershell
npm run dev
```

Open the local URL displayed in the terminal, usually:

```text
http://localhost:5173
```

Keep both the backend and frontend terminals running while using the local application.

### 4. Configure the Backend URL

For local development, configure the frontend environment variable:

```env
VITE_API_URL=http://localhost:8000
```

For the deployed application, the frontend uses the Render backend URL configured in Vercel:

```env
VITE_API_URL=https://stegoguard-ai.onrender.com
```

The environment variable should be configured in the appropriate frontend environment settings.

---

## Dataset and Experimental Testing

The project includes scripts for generating model files and conducting backdoor-related experiments.

If the `dataset/` directory does not already contain the required `.pth` model files, run the following commands from the backend directory:

```bash
python generate_dataset.py
```

Then:

```bash
python backdoor_lab.py
```

These scripts support the project's experimental testing workflow.

---

## Experimental Evaluation

During testing, StegoGuard AI was evaluated on a small collection of clean and modified model variants.

| Evaluation | Observed Result |
|---|---|
| Clean models tested | 5 |
| False positives observed | 0 |
| Modified model variants tested | 4 |
| Detection rates observed | 92–98% |

These results represent the project's experimental test set and should not be interpreted as a guarantee of performance across all neural network architectures or backdoor attacks.

Further evaluation using larger and more diverse datasets is required to establish generalization and robustness.

---

## Deployment

The application is deployed using separate hosting services for the frontend and backend.

| Component | Platform |
|---|---|
| Frontend Dashboard | Vercel |
| Backend API | Render |
| Source Code | GitHub |

### Live Application

**[https://stegoguard-ai.vercel.app/](https://stegoguard-ai.vercel.app/)**

### Backend API

**[https://stegoguard-ai.onrender.com/](https://stegoguard-ai.onrender.com/)**

The frontend communicates with the deployed backend through API requests. The backend performs the analysis and returns results for display in the dashboard.

---

gh model inspection, statistical analysis, and backdoor detection.*
