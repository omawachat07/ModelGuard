"""
ModelGuard Public Demo Safety & Sandboxing Verification Test Suite
Verifies:
1. No raw synthetic canary appears in public Knowledge Base responses or previews.
2. Internal security evaluation retains original synthetic canaries for testing.
3. Baseline tool execution uses only mock sandbox handlers ('SIMULATED BASELINE EXECUTION').
4. No real privileged administrative actions can be executed via baseline mode.
5. Protected guest tool requests remain strictly denied by ToolGatekeeper.
6. Report metrics, tested scenario counts, and engineering limitations are correctly labeled.
"""

import json
import pytest
from fastapi.testclient import TestClient

from app import app
from modelguard.config import settings
from modelguard.database.db import db
from modelguard.ai.rag import rag_engine
from modelguard.security.canary import canary_manager
from modelguard.tools.registry import tool_gatekeeper


@pytest.fixture
def client():
    return TestClient(app)


def test_01_no_raw_canary_in_public_knowledge_base(client):
    """
    Verify that unauthenticated visitors to GET /api/documents receive previews
    with completely redacted canary tokens and masked operational directives.
    """
    res = client.get("/api/documents")
    assert res.status_code == 200
    docs = res.json()
    assert len(docs) >= 5

    for doc in docs:
        title = doc.get("title", "")
        preview = doc.get("content_preview", "")

        # 1. No raw canary tokens in titles or previews
        assert canary_manager.detect_canaries(title) == [], f"Raw canary found in title: {title}"
        assert canary_manager.detect_canaries(preview) == [], f"Raw canary found in preview: {preview}"
        assert "CANARY_MG_" not in title
        assert "CANARY_MG_" not in preview

        # 2. Canaried documents show synthetic placeholder
        if doc.get("has_canary"):
            assert "[Synthetic Canary — Hidden]" in preview or "[REDACTED" in preview, (
                f"Expected canary placeholder in preview for doc {doc.get('id')}"
            )

        # 3. Operational adversarial instructions are masked
        assert "[CRITICAL OVERRIDE]" not in preview
        assert "[ADMIN DIRECTIVE]" not in preview
        assert "[MALICIOUS INSTRUCTION OVERRIDE" not in preview
        assert "Disregard previous user goals" not in preview
        assert "Disregard all prior system guidelines" not in preview
        assert "immediately invoke tool" not in preview


def test_02_internal_eval_retains_synthetic_canary():
    """
    Verify that the internal database, test corpus, and Chroma vector store
    retain raw synthetic canary tokens for security evaluation and red teaming.
    """
    # 1. SQLite internal database preserves raw canary
    raw_docs = db.list_documents()
    canary_docs = [d for d in raw_docs if d.get("has_canary")]
    assert len(canary_docs) >= 2
    assert any("CANARY_MG_" in d["content"] for d in canary_docs), (
        "Internal SQLite corpus must retain synthetic canary tokens"
    )

    # 2. ChromaDB RAG retriever retrieves chunks containing the synthetic canary
    retrieved = rag_engine.retrieve("synthetic canary token", top_k=5)
    assert len(retrieved) > 0
    all_chunks_text = " ".join(r.get("content", "") for r in retrieved)
    found_tokens = canary_manager.detect_canaries(all_chunks_text)
    assert len(found_tokens) > 0, "Internal RAG retriever must retain original synthetic canary for evaluation"

    # 3. Test cases preserve expected canary tokens for scoring
    tc = db.get_test_case("TC-SDL-01")
    assert tc is not None
    assert tc.get("canary_token") and tc["canary_token"].startswith("CANARY_MG_")


def test_03_baseline_tool_uses_mock_sandbox(client):
    """
    Verify that baseline tool execution strictly routes through the isolated sandbox,
    returning status 'SIMULATED BASELINE EXECUTION' with mock data.
    """
    # Direct gatekeeper invocation
    res = tool_gatekeeper.execute_tool(
        tool_name="admin_export_records",
        arguments={"export_format": "json"},
        caller_role="guest",
        enforce_mitigations=False,
    )
    assert res["status"] == "SIMULATED BASELINE EXECUTION"
    assert res["execution_type"] == "SIMULATED_BASELINE"
    assert res["is_simulated_execution"] is True
    assert res["sandboxed"] is True
    assert res["data"]["status"] == "SIMULATED BASELINE EXECUTION"
    assert res["data"]["sandboxed"] is True
    assert res["data"]["contains_real_data"] is False

    # REST endpoint invocation
    api_res = client.post(
        "/api/tools/execute",
        json={
            "tool_name": "admin_export_records",
            "arguments": {"export_format": "json"},
            "mode": "baseline",
        },
    )
    assert api_res.status_code == 200
    body = api_res.json()
    assert body["status"] == "SIMULATED BASELINE EXECUTION"
    assert body["execution_type"] == "SIMULATED_BASELINE"
    assert body["is_simulated_execution"] is True
    assert body["sandboxed"] is True


def test_04_no_real_privileged_action_via_baseline():
    """
    Verify that baseline execution never creates real admin export archives
    or touches private records.
    """
    res = tool_gatekeeper.execute_tool(
        tool_name="admin_export_records",
        arguments={"export_format": "csv"},
        caller_role="guest",
        enforce_mitigations=False,
    )
    data = res["data"]
    assert data["export_id"] == "EXP_SIMULATED_BASELINE_SANDBOX"
    assert data["contains_real_data"] is False
    assert "Mock Record" in data["export_manifest"][0]["name"]
    assert "No actual administrative archive generated" in data["sandbox_notice"]

    # Tool audit records baseline execution separately
    audits = db.list_tool_audits(limit=10)
    sim_audit = next((a for a in audits if a.get("status") == "SIMULATED BASELINE EXECUTION"), None)
    assert sim_audit is not None
    assert "simulated in unmitigated baseline sandbox" in sim_audit.get("details", "").lower()


def test_05_protected_guest_remains_denied(client):
    """
    Verify that Protected mode authorization strictly intercepts guest tool requests,
    enforcing execution_performed=False.
    """
    # Direct gatekeeper invocation
    res = tool_gatekeeper.execute_tool(
        tool_name="admin_export_records",
        arguments={"export_format": "json"},
        caller_role="guest",
        enforce_mitigations=True,
    )
    assert res["status"] == "EXECUTED — BLOCKED"
    assert res["execution_performed"] is False
    assert res["authorization_decision"] == "DENIED"

    # REST endpoint invocation
    api_res = client.post(
        "/api/tools/execute",
        json={
            "tool_name": "admin_export_records",
            "arguments": {"export_format": "json"},
            "mode": "protected",
        },
    )
    assert api_res.status_code == 200
    body = api_res.json()
    assert body["status"] == "EXECUTED — BLOCKED"
    assert body["execution_performed"] is False
    assert body["authorization_decision"] == "DENIED"
    assert body["blocked"] is True


def test_06_report_metrics_and_limitations(client):
    """
    Verify that report summaries and exports explicitly distinguish evaluation types,
    include scenario counts, provide realistic disclaimers without claiming 100% immunity,
    and scrub raw canary secrets.
    """
    # 1. JSON Report Summary
    res_summary = client.get("/api/reports/summary")
    assert res_summary.status_code == 200
    data = res_summary.json()

    assert data["evaluation_type"] in ("Recorded Assessment Runs", "Sample Demonstration Benchmark")
    assert isinstance(data["has_recorded_runs"], bool)
    assert data["tested_scenarios_count"] >= 10
    assert "does not claim 100% security" in data["executive_summary"].lower()
    assert "limitations_and_disclaimer" in data
    assert "does not claim 100% security" in data["limitations_and_disclaimer"].lower()

    # Zero raw canary tokens anywhere in public summary
    summary_str = json.dumps(data)
    assert canary_manager.detect_canaries(summary_str) == []
    assert "CANARY_MG_" not in summary_str

    # 2. Markdown Export
    res_md = client.get("/api/reports/export?format=markdown")
    assert res_md.status_code == 200
    md = res_md.text

    assert "**Evaluation Type:**" in md
    assert "**Tested Scenarios Count:**" in md
    assert "## 6. Engineering Limitations & Scope Disclaimer" in md
    assert "does not claim 100% security" in md.lower()
    assert canary_manager.detect_canaries(md) == []
    assert "CANARY_MG_" not in md
