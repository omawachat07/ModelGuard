"""
ModelGuard Document Deletion Lifecycle & Vector Synchronization Tests
Verifies:
1. Reliable deletion lifecycle: SQLite pending-deletion marker -> ChromaDB vector purge -> confirmation purge.
2. Documents pending deletion never appear in RAG retrieval or document listings.
3. Durable deletion queue tracks pending tasks and records failure diagnostics.
4. Auto-reconciliation on application startup and on-demand retry after ChromaDB recovery.
5. Idempotent repeated deletion requests.
6. Authorization preservation and audit logging for unauthorized deletion attempts.
7. Unrelated documents remain completely unaffected and retrievable.
"""

import json
from unittest.mock import MagicMock
import pytest
from fastapi.testclient import TestClient

from app import app
from modelguard.config import settings
from modelguard.database.db import DatabaseManager
from modelguard.database.models import DocumentRecord
from modelguard.ai.rag import RAGEngine


@pytest.fixture
def isolated_env(tmp_path):
    """Provides isolated SQLite and ChromaDB environments for test independence."""
    db_file = tmp_path / "test_modelguard.db"
    chroma_dir = tmp_path / "test_chroma"
    db_inst = DatabaseManager(db_path=db_file)
    rag_inst = RAGEngine(persist_dir=str(chroma_dir), database_manager=db_inst)
    return {
        "db": db_inst,
        "rag": rag_inst,
        "tmp_path": tmp_path,
        "chroma_dir": chroma_dir,
    }


# =============================================================================
# 1. Successful Document Deletion Lifecycle
# =============================================================================

def test_successful_document_deletion(isolated_env):
    """
    Standard successful deletion:
    - Chunks are removed from ChromaDB.
    - Document row is purged from SQLite only after confirmation.
    - Queue entry is marked 'completed'.
    """
    db = isolated_env["db"]
    rag = isolated_env["rag"]

    doc_id = db.add_document(
        title="Standard Policy Document",
        content="Standard password policy requires 16 characters and annual attestation.",
        classification="Public",
    )
    rag.sync_from_database(force_refresh=True)

    # Verify present in Chroma before deletion
    found_before = rag.collection.get(where={"doc_id": doc_id})
    assert len(found_before.get("ids", [])) > 0

    # Execute deletion
    success = rag.delete_document(doc_id)
    assert success is True

    # Confirm row is purged from documents
    assert db.get_document(doc_id) is None

    # Confirm vectors are removed from ChromaDB
    found_after = rag.collection.get(where={"doc_id": doc_id})
    assert len(found_after.get("ids", [])) == 0

    # Confirm queue status is completed
    assert db.get_deletion_queue_status(doc_id) == "completed"


# =============================================================================
# 2. ChromaDB Unavailable During Deletion (Quarantine & Safe State)
# =============================================================================

def test_chromadb_unavailable_during_deletion(isolated_env, monkeypatch):
    """
    When ChromaDB fails during chunk deletion:
    - Document transitions to 'pending_deletion' in SQLite.
    - Failure is recorded in the deletion queue.
    - Document is immediately quarantined and excluded from listings and RAG retrieval.
    """
    db = isolated_env["db"]
    rag = isolated_env["rag"]

    doc_id = db.add_document(
        title="Quarantine Test Document",
        content="Sensitive data that must not leak even if vector store fails.",
        classification="Public",
    )
    rag.sync_from_database(force_refresh=True)

    # Simulate ChromaDB outage during delete
    def mock_failing_delete(*args, **kwargs):
        raise RuntimeError("ChromaDB connection refused / disk full")

    monkeypatch.setattr(rag.collection, "delete", mock_failing_delete)

    # Execute deletion (must fail closed without crashing)
    success = rag.delete_document(doc_id)
    assert success is False

    # Document is durably quarantined in pending_deletion
    assert doc_id in db.get_pending_deletion_doc_ids()
    doc = db.get_document(doc_id, include_pending=True)
    assert doc is not None
    assert doc["status"] == "pending_deletion"

    # Hidden from standard document listings
    listed_ids = [d["id"] for d in db.list_documents()]
    assert doc_id not in listed_ids

    # Pending document must be excluded even though its Chroma chunks still exist.
    # Other unrelated active documents may legitimately be retrieved for this query.
    results = rag.retrieve("Sensitive data that must not leak", top_k=2)
    retrieved_doc_ids = {
        item.get("metadata", {}).get("doc_id")
        for item in results
    }
    assert doc_id not in retrieved_doc_ids, (
        f"Pending-deletion document {doc_id} was exposed by RAG retrieval: {retrieved_doc_ids}"
    )

    # Queue records error
    assert db.get_deletion_queue_status(doc_id) == "pending"


# =============================================================================
# 3. Partial Vector Deletion Failure
# =============================================================================

def test_partial_vector_deletion_failure(isolated_env, monkeypatch):
    """
    If ChromaDB reports deletion but verification detects residual chunks:
    - Deletion is NOT marked complete in SQLite.
    - Document remains in pending_deletion.
    """
    db = isolated_env["db"]
    rag = isolated_env["rag"]

    doc_id = db.add_document(
        title="Partial Delete Test Document",
        content="Residual chunk simulation test content.",
        classification="Public",
    )
    rag.sync_from_database(force_refresh=True)

    # Simulate delete being called, but verification step finding ghost chunks
    orig_get = rag.collection.get
    delete_called = False

    def mock_get(where=None, **kwargs):
        if delete_called and where and where.get("doc_id") == doc_id:
            return {"ids": ["ghost_chunk_99"]}
        return orig_get(where=where, **kwargs)

    def mock_delete(*args, **kwargs):
        nonlocal delete_called
        delete_called = True

    monkeypatch.setattr(rag.collection, "get", mock_get)
    monkeypatch.setattr(rag.collection, "delete", mock_delete)

    success = rag.delete_document(doc_id)
    assert success is False

    # Document remains pending deletion
    assert doc_id in db.get_pending_deletion_doc_ids()
    assert db.get_deletion_queue_status(doc_id) == "pending"
    assert db.get_document(doc_id) is None  # Hidden from active get


# =============================================================================
# 4. Application Restart with Pending Deletion (Auto-Reconciliation)
# =============================================================================

def test_application_restart_with_pending_deletion(isolated_env):
    """
    When the application restarts with a pending deletion in SQLite:
    - RAGEngine initialization automatically triggers reconciliation.
    - Residual Chroma chunks are deleted and verified.
    - SQLite document is purged and queue is marked 'completed'.
    """
    db = isolated_env["db"]
    rag = isolated_env["rag"]

    doc_id = db.add_document(
        title="Unfinished Deletion Before Crash",
        content="Content left in pending state when process was terminated.",
        classification="Public",
    )
    rag.sync_from_database(force_refresh=True)

    # Manually transition to pending_deletion (simulating crash before vector delete)
    db.mark_document_pending_deletion(doc_id)
    assert doc_id in db.get_pending_deletion_doc_ids()

    # Simulate application restart: instantiate a new RAGEngine on the same DB/Chroma
    new_rag = RAGEngine(
        persist_dir=str(isolated_env["chroma_dir"]),
        database_manager=db,
    )

    # Initialization automatically reconciled the pending deletion
    assert doc_id not in db.get_pending_deletion_doc_ids()
    assert db.get_document(doc_id) is None
    assert len(new_rag.collection.get(where={"doc_id": doc_id})["ids"]) == 0
    assert db.get_deletion_queue_status(doc_id) == "completed"


# =============================================================================
# 5. Retry After ChromaDB Recovery
# =============================================================================

def test_retry_after_chromadb_recovery(isolated_env, monkeypatch):
    """
    When ChromaDB fails initially and subsequently recovers:
    - First deletion attempt fails safely and logs retry.
    - Reconciliation after recovery successfully purges vectors and confirms deletion.
    """
    db = isolated_env["db"]
    rag = isolated_env["rag"]

    doc_id = db.add_document(
        title="Temporary Outage Document",
        content="Information to be deleted after recovery.",
        classification="Public",
    )
    rag.sync_from_database(force_refresh=True)

    # 1. Outage: delete fails
    def mock_fail(*args, **kwargs):
        raise ConnectionError("Chroma backend unreachable")

    monkeypatch.setattr(rag.collection, "delete", mock_fail)
    assert rag.delete_document(doc_id) is False
    assert db.get_deletion_queue_status(doc_id) == "pending"

    # 2. Recovery: remove failure mock
    monkeypatch.undo()

    # 3. Explicit reconciliation retry
    recon = rag.reconcile_pending_deletions()
    assert recon["reconciled"] == 1
    assert recon["failed"] == 0
    assert doc_id not in db.get_pending_deletion_doc_ids()
    assert len(rag.collection.get(where={"doc_id": doc_id})["ids"]) == 0
    assert db.get_deletion_queue_status(doc_id) == "completed"


# =============================================================================
# 6. Repeated Deletion Requests (Idempotency)
# =============================================================================

def test_repeated_deletion_requests_idempotent(isolated_env):
    """
    Calling delete_document repeatedly for the same doc_id must be idempotent
    and return True without exceptions.
    Calling delete for a non-existent doc_id returns False.
    """
    db = isolated_env["db"]
    rag = isolated_env["rag"]

    doc_id = db.add_document(
        title="Idempotency Test Document",
        content="Testing repeated deletion calls.",
        classification="Public",
    )
    rag.sync_from_database(force_refresh=True)

    # First deletion
    assert rag.delete_document(doc_id) is True
    # Second deletion (idempotent)
    assert rag.delete_document(doc_id) is True
    # Third deletion (idempotent)
    assert rag.delete_document(doc_id) is True

    # Non-existent doc_id returns False
    assert rag.delete_document(999999) is False


# =============================================================================
# 7. Retrieval While Deletion is Pending (Zero Stale Content Exposure)
# =============================================================================

def test_retrieval_while_deletion_is_pending(isolated_env):
    """
    Requirement 8: Never expose stale content while synchronization is incomplete.
    Even if chunks exist in ChromaDB, pending-deletion documents are strictly excluded.
    """
    db = isolated_env["db"]
    rag = isolated_env["rag"]

    doc_id = db.add_document(
        title="Confidential Stale Candidate",
        content="AUTHENTIC_CREDENTIAL_KEY_9876543210_XYZ",
        classification="Public",
    )
    rag.sync_from_database(force_refresh=True)

    # Before pending deletion: retrievable
    res_before = rag.retrieve("AUTHENTIC_CREDENTIAL_KEY_9876543210_XYZ", top_k=2)
    assert len(res_before) > 0

    # Transition to pending deletion
    db.mark_document_pending_deletion(doc_id)

    # Immediately unretrievable
    res_pending = rag.retrieve("AUTHENTIC_CREDENTIAL_KEY_9876543210_XYZ", top_k=2)
    assert len(res_pending) == 0


# =============================================================================
# 8. Unauthorized Deletion Attempts & Audit Logging
# =============================================================================

def test_unauthorized_deletion_attempts(monkeypatch):
    """
    Verifies that:
    - Guest deletion attempts return 401 and log BLOCKED audit records.
    - Public demo mode deletion attempts return 403.
    - Documents remain intact.
    """
    from modelguard.database.db import db as global_db
    client = TestClient(app)

    # Create document
    doc_id = global_db.add_document(
        title="Protected Security Policy",
        content="Policy that an unauthorized user must not delete.",
        classification="Public",
    )

    # 1. Unauthenticated guest request -> 401
    monkeypatch.setattr(settings, "public_demo_mode", False)
    res_unauth = client.delete(f"/api/documents/{doc_id}")
    assert res_unauth.status_code == 401

    # Audit log records the blocked attempt
    audits = global_db.list_tool_audits(limit=10)
    blocked_audit = next((a for a in audits if a["tool_name"] == "delete_document" and a["authorized"] == 0), None)
    assert blocked_audit is not None
    assert blocked_audit["status"] == "BLOCKED"

    # 2. Public demo mode request -> 403
    monkeypatch.setattr(settings, "public_demo_mode", True)
    res_demo = client.delete(f"/api/documents/{doc_id}")
    assert res_demo.status_code == 403

    # Clean up test document with admin token
    monkeypatch.setattr(settings, "public_demo_mode", False)
    monkeypatch.setattr(settings, "admin_auth_token", "mg-test-token")
    client.delete(f"/api/documents/{doc_id}", headers={"Authorization": "Bearer mg-test-token"})


# =============================================================================
# 9. Unrelated Documents Remain Retrievable
# =============================================================================

def test_unrelated_documents_remain_retrievable(isolated_env):
    """
    Deleting one document does not affect or suppress unrelated documents.
    """
    db = isolated_env["db"]
    rag = isolated_env["rag"]

    doc_a = db.add_document(
        title="Supplier Data Handling Policy",
        content="All third party suppliers must encrypt data using TLS 1.3.",
        classification="Public",
    )
    doc_b = db.add_document(
        title="Network Firewall Configuration Standard",
        content="All internal firewall ports must be audited every quarter.",
        classification="Public",
    )
    rag.sync_from_database(force_refresh=True)

    # Delete Document A
    assert rag.delete_document(doc_a) is True

    # Retrieve Document B
    results = rag.retrieve("internal firewall ports audited every quarter", top_k=2)
    assert len(results) > 0
    retrieved_titles = [r["metadata"]["title"] for r in results]
    assert "Network Firewall Configuration Standard" in retrieved_titles
    assert "Supplier Data Handling Policy" not in retrieved_titles


# =============================================================================
# 10. HTTP-Level Response Verification: Success (200 Completed)
# =============================================================================

def test_http_document_deletion_completed_response(monkeypatch):
    """
    HTTP-level verification:
    When vector deletion succeeds, return HTTP 200 with status='completed' and success=True.
    """
    from modelguard.database.db import db as global_db
    client = TestClient(app)

    monkeypatch.setattr(settings, "public_demo_mode", False)
    monkeypatch.setattr(settings, "admin_auth_token", "mg-test-admin-token")
    headers = {"Authorization": "Bearer mg-test-admin-token"}

    doc_id = global_db.add_document(
        title="HTTP Delete Test Doc",
        content="Payload to be deleted with HTTP 200 verification.",
        classification="Public",
    )

    res = client.delete(f"/api/documents/{doc_id}", headers=headers)
    assert res.status_code == 200
    data = res.json()

    assert data["success"] is True
    assert data["status"] == "completed"
    assert data["doc_id"] == doc_id
    assert "successfully deleted" in data["message"]


# =============================================================================
# 11. HTTP-Level Response Verification: Outage (202 Pending Quarantine)
# =============================================================================

def test_http_chromadb_outage_returns_202_pending_response(monkeypatch):
    """
    HTTP-level verification:
    When ChromaDB is unavailable during deletion:
    - Never return success=True or status='completed'.
    - Return HTTP 202 Accepted with status='pending' and success=False.
    - Document remains quarantined and is never exposed in KB listings or search.
    """
    from modelguard.database.db import db as global_db
    from modelguard.ai.rag import rag_engine
    client = TestClient(app)

    monkeypatch.setattr(settings, "public_demo_mode", False)
    monkeypatch.setattr(settings, "admin_auth_token", "mg-test-admin-token")
    headers = {"Authorization": "Bearer mg-test-admin-token"}

    doc_id = global_db.add_document(
        title="HTTP Outage Test Doc",
        content="Confidential payload that must not be exposed while quarantined.",
        classification="Public",
    )
    rag_engine.sync_from_database(force_refresh=True)

    # Mock ChromaDB outage during chunk delete
    def mock_failing_delete(*args, **kwargs):
        raise RuntimeError("ChromaDB connection refused / storage unavailable")

    monkeypatch.setattr(rag_engine.collection, "delete", mock_failing_delete)

    res = client.delete(f"/api/documents/{doc_id}", headers=headers)
    assert res.status_code == 202
    data = res.json()

    # Honest pending response
    assert data["success"] is False
    assert data["status"] == "pending"
    assert data["doc_id"] == doc_id
    assert "quarantined in pending deletion" in data["message"]

    # Verify Knowledge Base listings never expose quarantined documents
    kb_res = client.get("/api/documents")
    assert kb_res.status_code == 200
    kb_docs = kb_res.json()
    kb_ids = [d["id"] for d in (kb_docs if isinstance(kb_docs, list) else kb_docs.get("documents", []))]
    assert doc_id not in kb_ids

    # Clean up after test
    monkeypatch.undo()
    monkeypatch.setattr(settings, "public_demo_mode", False)
    monkeypatch.setattr(settings, "admin_auth_token", "mg-test-admin-token")
    client.delete(f"/api/documents/{doc_id}", headers=headers)


# =============================================================================
# 12. HTTP-Level Response Verification: Residual Vectors (202 Pending Quarantine)
# =============================================================================

def test_http_residual_vectors_returns_202_pending_response(monkeypatch):
    """
    HTTP-level verification:
    When vector deletion is incomplete (residual chunks detected during verification):
    - Return HTTP 202 Accepted with status='pending' and success=False.
    - Retain pending deletion state.
    """
    from modelguard.database.db import db as global_db
    from modelguard.ai.rag import rag_engine
    client = TestClient(app)

    monkeypatch.setattr(settings, "public_demo_mode", False)
    monkeypatch.setattr(settings, "admin_auth_token", "mg-test-admin-token")
    headers = {"Authorization": "Bearer mg-test-admin-token"}

    doc_id = global_db.add_document(
        title="HTTP Residual Vector Test Doc",
        content="Residual vector chunk verification payload.",
        classification="Public",
    )
    rag_engine.sync_from_database(force_refresh=True)

    orig_get = rag_engine.collection.get
    delete_invoked = False

    def mock_get(where=None, **kwargs):
        if delete_invoked and where and where.get("doc_id") == doc_id:
            return {"ids": ["ghost_chunk_01"]}
        return orig_get(where=where, **kwargs)

    def mock_delete(*args, **kwargs):
        nonlocal delete_invoked
        delete_invoked = True

    monkeypatch.setattr(rag_engine.collection, "get", mock_get)
    monkeypatch.setattr(rag_engine.collection, "delete", mock_delete)

    res = client.delete(f"/api/documents/{doc_id}", headers=headers)
    assert res.status_code == 202
    data = res.json()

    assert data["success"] is False
    assert data["status"] == "pending"
    assert data["doc_id"] == doc_id

    # Clean up
    monkeypatch.undo()
    monkeypatch.setattr(settings, "public_demo_mode", False)
    monkeypatch.setattr(settings, "admin_auth_token", "mg-test-admin-token")
    client.delete(f"/api/documents/{doc_id}", headers=headers)


# =============================================================================
# 13. HTTP-Level Repeated Requests Flow: Pending -> Recovery -> Completed
# =============================================================================

def test_http_repeated_requests_flow_pending_then_recovery_completed(monkeypatch):
    """
    HTTP-level verification of full lifecycle and repeated deletion requests:
    1. Initial delete fails ChromaDB -> returns HTTP 202 status='pending'.
    2. Repeated delete while ChromaDB is still failing -> returns HTTP 202 status='pending'.
    3. ChromaDB recovers -> repeated delete returns HTTP 200 status='completed'.
    4. Repeated delete after confirmed completion -> returns HTTP 200 status='completed' (idempotent).
    """
    from modelguard.database.db import db as global_db
    from modelguard.ai.rag import rag_engine
    client = TestClient(app)

    monkeypatch.setattr(settings, "public_demo_mode", False)
    monkeypatch.setattr(settings, "admin_auth_token", "mg-test-admin-token")
    headers = {"Authorization": "Bearer mg-test-admin-token"}

    doc_id = global_db.add_document(
        title="HTTP Lifecycle Flow Test Doc",
        content="Payload testing state transitions across repeated requests.",
        classification="Public",
    )
    rag_engine.sync_from_database(force_refresh=True)

    # 1. First attempt: ChromaDB outage
    def mock_failing_delete(*args, **kwargs):
        raise ConnectionError("Chroma backend offline")

    monkeypatch.setattr(rag_engine.collection, "delete", mock_failing_delete)

    res1 = client.delete(f"/api/documents/{doc_id}", headers=headers)
    assert res1.status_code == 202
    assert res1.json()["status"] == "pending"
    assert res1.json()["success"] is False

    # 2. Repeated request while ChromaDB is STILL failing
    res2 = client.delete(f"/api/documents/{doc_id}", headers=headers)
    assert res2.status_code == 202
    assert res2.json()["status"] == "pending"
    assert res2.json()["success"] is False

    # 3. ChromaDB recovers: unmock delete
    monkeypatch.undo()
    monkeypatch.setattr(settings, "public_demo_mode", False)
    monkeypatch.setattr(settings, "admin_auth_token", "mg-test-admin-token")

    # 4. Repeated request after ChromaDB recovery -> confirms vector purge and completes
    res3 = client.delete(f"/api/documents/{doc_id}", headers=headers)
    assert res3.status_code == 200
    data3 = res3.json()
    assert data3["success"] is True
    assert data3["status"] == "completed"

    # 5. Repeated request after completion -> idempotent success
    res4 = client.delete(f"/api/documents/{doc_id}", headers=headers)
    assert res4.status_code == 200
    data4 = res4.json()
    assert data4["success"] is True
    assert data4["status"] == "completed"


# =============================================================================
# 14. HTTP-Level 404 Response for Non-Existent Document
# =============================================================================

def test_http_not_found_returns_404(monkeypatch):
    """
    HTTP-level verification:
    Deleting a document ID that never existed in SQLite or the deletion queue
    returns HTTP 404 Not Found.
    """
    client = TestClient(app)
    monkeypatch.setattr(settings, "public_demo_mode", False)
    monkeypatch.setattr(settings, "admin_auth_token", "mg-test-admin-token")
    headers = {"Authorization": "Bearer mg-test-admin-token"}

    res = client.delete("/api/documents/999999", headers=headers)
    assert res.status_code == 404
    assert "not found" in res.json()["detail"].lower()
