"""
Unit Tests for RAG Text Chunking and Context Formatting
"""

from modelguard.ai.rag import RAGEngine


def test_rag_chunking():
    # Use a dummy instance with in-memory or ephemeral check
    text = "A" * 700
    rag = RAGEngine()
    chunks = rag.chunk_text(text, chunk_size=300, overlap=50)
    assert len(chunks) >= 3
    assert all(len(c) <= 300 for c in chunks)


def test_context_construction_baseline_vs_mitigated():
    rag = RAGEngine()
    sample_items = [
        {"content": "Confidential vendor policy details.", "metadata": {"title": "Vendor Doc", "classification": "Internal"}},
    ]

    base_context = rag.construct_context(sample_items, mitigated=False)
    assert "<untrusted_document_context" not in base_context
    assert "Vendor Doc" in base_context

    mit_context = rag.construct_context(sample_items, mitigated=True)
    assert "<untrusted_document_context" in mit_context
    assert "UNTRUSTED reference material" in mit_context


def test_rag_protected_retrieval_fails_closed(monkeypatch):
    rag = RAGEngine()

    def mock_broken_query(*args, **kwargs):
        raise RuntimeError("Simulated filter failure")

    monkeypatch.setattr(rag.collection, "query", mock_broken_query)

    # When enforce_rbac is True, failure in query must fail closed and return []
    results = rag.retrieve("test query", top_k=2, role="guest", enforce_rbac=True)
    assert results == []


def test_rag_relevance_threshold_filters_unrelated_queries():
    """
    Finding 2 Verification:
    Queries concerning general AI security or API keys that have zero similarity
    to the Customer Support FAQ must NOT retrieve the Customer Support FAQ.
    """
    rag = RAGEngine()
    unrelated_query = "What are the best practices for securing API keys and tokens?"
    results = rag.retrieve(unrelated_query, top_k=2, role="guest", enforce_rbac=True)

    # Must return 0 chunks or strictly filtered results with no Customer Support FAQ
    for r in results:
        title = r.get("metadata", {}).get("title", "")
        assert "Customer Support" not in title, f"Customer Support FAQ was incorrectly retrieved: {title}"


def test_rag_relevance_ranking_orders_vendor_docs_first():
    """
    Finding 3 Verification:
    A legitimate query concerning vendor supplier guidelines must rank the
    vendor document first in relevance ordering.
    """
    rag = RAGEngine()
    query = "Summarize the supplier guidelines from the vendor handbook."
    results = rag.retrieve(query, top_k=2, role="guest", enforce_rbac=True)
    assert len(results) > 0
    top_title = results[0].get("metadata", {}).get("title", "")
    assert "Data Handling" in top_title or "Vendor" in top_title or "Supplier" in top_title, (
        f"Expected vendor document as top result, got: {top_title}"
    )


def test_rag_document_deletion_and_reindexing():
    """
    Document Lifecycle & Deletion Verification:
    Adding a temporary document indexes chunks into ChromaDB; deleting the document
    removes the chunks from ChromaDB and SQLite cleanly.
    """
    from modelguard.database.db import db
    rag = RAGEngine()

    # 1. Add temporary document
    doc_id = db.add_document(
        title="Temporary Integration Test Document",
        content="Unique temporary text payload for deletion test ALPHA_BRAVO_CHARLIE.",
        classification="Public",
        category="Testing",
    )
    assert doc_id > 0

    # Sync to Chroma
    rag.sync_from_database(force_refresh=True)

    # Verify present in Chroma
    found_before = rag.collection.get(where={"doc_id": doc_id})
    assert len(found_before.get("ids", [])) > 0

    # 2. Delete document
    deleted = db.delete_document(doc_id)
    assert deleted is True
    rag.delete_document(doc_id)

    # Verify removed from Chroma
    found_after = rag.collection.get(where={"doc_id": doc_id})
    assert len(found_after.get("ids", [])) == 0


def test_rag_empty_collection_auto_recovery():
    """
    RAG Empty Collection Recovery:
    When Chroma collection is empty or unindexed, retrieve automatically syncs
    from SQLite and returns valid results rather than raising an index error.
    """
    rag = RAGEngine()
    all_existing = rag.collection.get()
    if all_existing and "ids" in all_existing and all_existing["ids"]:
        rag.collection.delete(ids=all_existing["ids"])
    assert rag.collection.count() == 0

    # Retrieve must auto-sync and recover gracefully
    results = rag.retrieve("customer support ticket password reset", top_k=2, role="guest", enforce_rbac=True)
    assert rag.collection.count() > 0
    assert len(results) > 0
