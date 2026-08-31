"""
Web Dashboard Backend
=======================
A small FastAPI server that lets a non-terminal user paste code (or upload
a file) and get a visual security report in the browser.

Run with:
  uvicorn main:app --reload --port 8000
"""

import os
import sys
import tempfile
from dataclasses import asdict

from fastapi import FastAPI, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from baseline.scanner import scan_path
from agent.auditor import audit_path

app = FastAPI(title="AI Security Auditor API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # demo/dev only — restrict in a real deployment
    allow_methods=["*"],
    allow_headers=["*"],
)


class CodeSnippet(BaseModel):
    filename: str  # used only to infer the language extension, e.g. "snippet.py"
    code: str
    mode: str = "agent"  # "agent" | "baseline" | "both"


def _run_scan(path: str, mode: str):
    result = {}
    if mode in ("baseline", "both"):
        result["baseline"] = [asdict(f) for f in scan_path(path)]
    if mode in ("agent", "both"):
        result["agent"] = [asdict(f) for f in audit_path(path)]
    return result


@app.post("/api/scan-snippet")
def scan_snippet(payload: CodeSnippet):
    """Scan a pasted code snippet. Writes it to a temp file with the right
    extension so the language-specific rules/prompts apply correctly."""
    suffix = os.path.splitext(payload.filename)[1] or ".py"
    with tempfile.NamedTemporaryFile(mode="w", suffix=suffix, delete=False) as tmp:
        tmp.write(payload.code)
        tmp_path = tmp.name

    try:
        result = _run_scan(tmp_path, payload.mode)
    finally:
        os.unlink(tmp_path)

    return result


@app.post("/api/scan-file")
async def scan_file(file: UploadFile = File(...), mode: str = Form("agent")):
    """Scan an uploaded file."""
    suffix = os.path.splitext(file.filename)[1] or ".py"
    contents = await file.read()

    with tempfile.NamedTemporaryFile(mode="wb", suffix=suffix, delete=False) as tmp:
        tmp.write(contents)
        tmp_path = tmp.name

    try:
        result = _run_scan(tmp_path, mode)
    finally:
        os.unlink(tmp_path)

    return result


@app.get("/api/health")
def health():
    return {"status": "ok"}
