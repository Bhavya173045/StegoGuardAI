# StegoGuard AI — Full Stack

This zip contains two separate projects, meant to run **at the same time**,
side by side:

```
stego-detector/    ← Python backend (detection engine + API)
StegoGuardAI_wired/ ← React frontend (dashboard UI)
```

Open BOTH folders in VS Code (either as two windows, or as a multi-root
workspace). You need two terminals running simultaneously — closing either
one breaks the connection.

## 1. Start the backend

```bash
cd stego-detector
pip install -r requirements.txt
uvicorn api:app --reload --port 8000
```

Verify it's alive: open `http://localhost:8000/api/health` in a browser —
you should see `{"status": "ok", ...}`.

If `dataset/` doesn't already contain `.pth` files, generate them first:
```bash
python generate_dataset.py
python backdoor_lab.py
```

## 2. Start the frontend

In a **second, separate terminal**:
```bash
cd StegoGuardAI_wired
npm install
npm run dev
```
(A `.env` file is already included, pointing the frontend at
`http://localhost:8000` — no code changes needed.)

Open whatever local URL it prints (usually `http://localhost:3000` or
`:5173`).

## 3. Confirm it's actually connected

Select a model from the dropdown, click "Run Full Security Audit," and open
your browser's DevTools → Network tab. You should see a live request to
`localhost:8000/api/scan/...` returning real data — not a hardcoded
placeholder.

## What was added to make this connection work

- `stego-detector/api.py` — the FastAPI layer that exposes your existing
  detectors (`inspector.py`, `backdoor_inspector.py`, `trigger_probe.py`,
  `heatmap_visualizer.py`) as HTTP endpoints the frontend can call. This
  file was missing from the backend zip, so the frontend had nothing to
  talk to until now.
- `stego-detector/requirements.txt` — dependency list for a repeatable setup.
- `StegoGuardAI_wired/.env` — tells the frontend where the backend lives.

No other files in either project were modified.
