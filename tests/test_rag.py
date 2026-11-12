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
