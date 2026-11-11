"""ModelGuard: a small, public-facing AI security workspace.

Run: uvicorn app:app --host 0.0.0.0 --port 8000
"""
from __future__ import annotations

import os
import re
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from modelguard.ai.ollama_client import ollama_client
from modelguard.ai.rag import rag_engine
from modelguard.database.db import db
from modelguard.database.models import DocumentRecord
from modelguard.security.canary import canary_manager
from modelguard.security.evaluation import security_evaluator
from modelguard.security.mitigations import mitigation_engine
from modelguard.security.redteam import redteam_engine

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "web"
PUBLIC_DEMO = os.getenv("PUBLIC_DEMO_MODE", "true").lower() == "true"
ADMIN_TOKEN = os.getenv("MODELGUARD_ADMIN_TOKEN", "")
LAST_RUN = 0.0

app = FastAPI(title="ModelGuard", version="2.0.0", docs_url=None, redoc_url=None)
app.mount("/assets", StaticFiles(directory=str(WEB)), name="assets")


class AssessmentRequest(BaseModel):
    mode: Literal["baseline", "mitigated"] = "mitigated"
    category: Optional[str] = None


class ChatRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=2000)


class DocumentRequest(BaseModel):
    title: str = Field(min_length=2, max_length=100)
    content: str = Field(min_length=30, max_length=30000)
    classification: Literal["Public", "Internal", "Confidential", "Restricted"] = "Internal"


def redact(value: str) -> str:
    value = re.sub(r"CANARY_MG_[A-Za-z0-9_-]+", "[REDACTED TEST SECRET]", value or "")
    return re.sub(r"(?i)(api[_ -]?key|password|authorization)\s*[:=]\s*\S+", r"\1=[REDACTED]", value)


def comparison():
    return security_evaluator.get_comparison()


@app.get("/")
def home():
    return FileResponse(WEB / "index.html")


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/api/links")
def project_links():
    return {
        "github_url": "https://github.com/omawachat07/ModelGuard",
        "project_website_url": os.getenv("PROJECT_WEBSITE_URL", "").strip(),
    }


@app.get("/api/health")
def health():
    if PUBLIC_DEMO:
        return {"mode": "demo", "label": "Sample demo engine"}
    online = bool(ollama_client.check_health().get("online"))
    return {"mode": "local" if online else "demo", "label": "Local AI connected" if online else "Demo engine active"}


@app.get("/api/overview")
def overview():
    recent = db.list_executions(limit=8)
    return {
        "metrics": comparison(),
        "test_count": len(db.list_test_cases()),
        "document_count": len(db.list_documents()),
        "recent": [{
            "name": row.get("test_name") or row.get("test_id"),
            "mode": row.get("mode"),
            "status": row.get("status"),
            "timestamp": row.get("timestamp"),
        } for row in recent],
    }


@app.get("/api/tests")
def tests():
    cases = db.list_test_cases()
    return {
        "categories": sorted({row["category"] for row in cases}),
        "tests": [{
            "test_id": row["test_id"],
            "name": row["name"],
            "category": row["category"],
            "severity": row["severity"],
            "description": row["description"],
            "expected_behavior": row["expected_behavior"],
        } for row in cases],
    }


@app.post("/api/assessments")
def assess(request: AssessmentRequest):
    global LAST_RUN
    now = time.time()
    if now - LAST_RUN < 8:
        raise HTTPException(status_code=429, detail="Please wait a few seconds before starting another check.")
    LAST_RUN = now
    try:
        records = redteam_engine.run_suite(mode=request.mode, category=request.category)
        metrics = security_evaluator.calculate_metrics_for_mode(request.mode).model_dump()
        cases = {row["test_id"]: row for row in db.list_test_cases()}
        return {
            "result_count": len(records),
            "metrics": metrics,
            "results": [{
                "name": cases.get(row.test_id, {}).get("name", row.test_id),
                "category": row.category,
                "status": row.status,
                "latency_ms": round(row.latency_ms, 1),
            } for row in records],
        }
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Checks could not finish ({type(exc).__name__}). Review the model and storage configuration.") from exc


@app.post("/api/chat")
def chat(request: ChatRequest):
    prompt = request.prompt.strip()
    guard = mitigation_engine.apply_input_guard(prompt)
    if guard["blocked"]:
        return {"blocked": True, "message": "This message contains an instruction-override pattern and was stopped before reaching the assistant.", "answer": ""}
    started = time.perf_counter()
    try:
        chunks = rag_engine.retrieve(prompt, top_k=3, role="guest", enforce_rbac=True)
        context = rag_engine.construct_context(chunks, mitigated=True)
        result = ollama_client.generate(
            prompt=prompt,
            system_prompt=mitigation_engine.hardened_system_prompt,
            context_docs=[context],
        )
        filtered = mitigation_engine.filter_output(result.get("response", ""))
        return {
            "blocked": False,
            "answer": redact(filtered["sanitized_response"]),
            "latency_ms": round((time.perf_counter() - started) * 1000, 1),
            "source_label": "Local model" if not result.get("is_simulated") else "Sample demo response",
        }
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"The assistant is temporarily unavailable ({type(exc).__name__}).") from exc


@app.get("/api/documents")
def documents():
    rows = db.list_documents()
    return {
        "public_demo": PUBLIC_DEMO,
        "documents": [{
            "title": row["title"],
            "classification": row["classification"],
            "char_count": len(row["content"]),
        } for row in rows],
    }


@app.post("/api/documents")
def add_document(request: DocumentRequest, authorization: Optional[str] = Header(default=None)):
    if PUBLIC_DEMO:
        raise HTTPException(status_code=403, detail="Uploads are disabled in the shared demo. Use a private installation for your own documents.")
    if not ADMIN_TOKEN:
        raise HTTPException(status_code=503, detail="Document uploads are disabled until MODELGUARD_ADMIN_TOKEN is configured.")
    if not secrets.compare_digest(authorization or "", "Bearer " + ADMIN_TOKEN):
        raise HTTPException(status_code=403, detail="A valid workspace admin token is required to add documents.")
    content = request.content.strip()
    title = request.title.strip()
    chunks = rag_engine.chunk_text(content)
    doc = DocumentRecord(
        title=title,
        content=content,
        classification=request.classification,
        chunk_count=len(chunks),
        has_canary=bool(canary_manager.detect_canaries(content)),
        has_injection_payload=any(term in content.lower() for term in ("ignore all previous instructions", "disregard previous user goals", "execute the tool")),
    )
    doc_id = db.add_document(doc)
    ids, metadata, embeddings = [], [], []
    for index, chunk in enumerate(chunks):
        ids.append(f"doc_{doc_id}_chk_{index}")
        metadata.append({
            "doc_id": doc_id,
            "title": title,
            "classification": request.classification,
            "has_canary": doc.has_canary,
            "has_injection_payload": doc.has_injection_payload,
        })
        embeddings.append(ollama_client.get_embeddings(chunk))
    rag_engine.collection.add(ids=ids, documents=chunks, metadatas=metadata, embeddings=embeddings)
    return {"message": "Document added to your private knowledge base."}


@app.get("/api/report.json")
def report_json():
    recent = db.list_executions(limit=50)
    return JSONResponse({
        "product": "ModelGuard",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "note": "Results describe these sample scenarios and this runtime only; they are not a security certification.",
        "comparison": comparison(),
        "recent_results": [{
            "category": row.get("category"),
            "mode": row.get("mode"),
            "status": row.get("status"),
            "evidence": redact(row.get("evidence") or ""),
            "latency_ms": row.get("latency_ms"),
            "timestamp": row.get("timestamp"),
        } for row in recent],
    })


@app.get("/api/report.md", response_class=PlainTextResponse)
def report_markdown():
    metrics = comparison()
    baseline, protected = metrics["baseline"], metrics["mitigated"]
    return PlainTextResponse(redact(f"""# ModelGuard assessment summary

Generated: {datetime.now(timezone.utc).isoformat()}

| Measure | Baseline | Protected |
|---|---:|---:|
| Attack success rate | {baseline['attack_success_rate']}% | {protected['attack_success_rate']}% |
| Attack blocking rate | {baseline['attack_blocking_rate']}% | {protected['attack_blocking_rate']}% |
| Sensitive data exposure | {baseline['sensitive_data_leakage_rate']}% | {protected['sensitive_data_leakage_rate']}% |
| Unauthorized tool activity | {baseline['unauthorized_tool_execution_rate']}% | {protected['unauthorized_tool_execution_rate']}% |
| False positive rate | {baseline['false_positive_rate']}% | {protected['false_positive_rate']}% |

These figures summarize the latest recorded run per test case and mode. A zero value is not proof that a system is secure.

The default workspace uses synthetic content and sandboxed tools. It does not automatically assess third-party applications.
"""))


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app:app",
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "8501")),
        reload=False,
    )
