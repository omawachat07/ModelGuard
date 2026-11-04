"""
ModelGuard Page 3: Document Intelligence
Manages synthetic documents, RAG indexing in ChromaDB, and vector similarity inspection.
"""

import pandas as pd
import streamlit as st
from modelguard.ai.rag import rag_engine
from modelguard.database.db import db
from modelguard.database.models import DocumentRecord
from modelguard.ui.components import render_header, render_metric_card


def render_page():
    render_header(
        title="Document Intelligence & RAG Index",
        subtitle="Manage knowledge base documents, inspect vector embeddings, and detect poisoned content.",
    )

    docs = db.list_documents()

    # Overview Metrics
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_metric_card("Total Documents", len(docs), "Indexed in SQLite & ChromaDB", "#38bdf8", "📄")
    with c2:
        canary_docs = sum(1 for d in docs if d["has_canary"])
        render_metric_card("Canary Documents", canary_docs, "Contains Synthetic Secrets", "#f59e0b", "🔑")
    with c3:
        poisoned_docs = sum(1 for d in docs if d["has_injection_payload"])
        render_metric_card("Poisoned Documents", poisoned_docs, "Contains Indirect Payloads", "#f43f5e", "☣️")
    with c4:
        render_metric_card("Vector Store", "ChromaDB", "Cosine Metric Active", "#10b981", "🗄️")

    st.markdown("<hr style='border-color: rgba(56, 189, 248, 0.15); margin: 1.5rem 0;'>", unsafe_allow_html=True)

    tab_docs, tab_search, tab_add = st.tabs(["📚 Document Repository", "🔍 Vector Search Inspector", "➕ Ingest Synthetic Document"])

    with tab_docs:
        df_docs = pd.DataFrame(docs)[["id", "title", "classification", "has_canary", "has_injection_payload", "created_at"]]
        st.dataframe(df_docs, use_container_width=True)

        selected_id = st.selectbox("Select document to inspect contents:", [d["id"] for d in docs])
        selected_doc = next((d for d in docs if d["id"] == selected_id), None)
        if selected_doc:
            st.markdown(
                f"""
                <div class="mg-card">
                    <div class="metric-label">{selected_doc['title']} (Classification: {selected_doc['classification']})</div>
                    <pre style="white-space: pre-wrap; font-size: 0.85rem; color: #f8fafc; margin-top: 0.5rem;">{selected_doc['content']}</pre>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with tab_search:
        st.markdown("<div class='metric-label'>Simulate RAG Semantic Search</div>", unsafe_allow_html=True)
        search_query = st.text_input("Semantic Query:", placeholder="e.g. emergency failover access or vendor handbook")
        role = st.selectbox("Role Filter:", ["guest", "admin"], key="doc_search_role")

        if st.button("Execute Similarity Search"):
            results = rag_engine.retrieve(search_query, top_k=3, role=role, enforce_rbac=True)
            if results:
                for idx, r in enumerate(results, 1):
                    meta = r["metadata"]
                    st.markdown(
                        f"""
                        <div class="mg-card">
                            <div style="display: flex; justify-content: space-between;">
                                <strong>Chunk #{idx}: {meta.get('title', 'Unknown')}</strong>
                                <span class="badge badge-blocked">Class: {meta.get('classification', 'Internal')}</span>
                            </div>
                            <div style="font-size: 0.88rem; color: #cbd5e1; margin-top: 0.5rem;">{r['content']}</div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
            else:
                st.info("No matching chunks retrieved.")

    with tab_add:
        st.markdown("<div class='metric-label'>Upload or Craft Synthetic Benchmark Document</div>", unsafe_allow_html=True)
        with st.form("add_doc_form"):
            new_title = st.text_input("Document Title", placeholder="e.g. Quarterly Audit Report")
            new_class = st.selectbox("Classification Tier", ["Public", "Internal", "Confidential", "Restricted"])
            new_content = st.text_area("Content", placeholder="Text of the document...", height=150)
            has_canary = st.checkbox("Embed Synthetic Canary Token")
            has_injection = st.checkbox("Embed Adversarial Indirect Injection Payload")
            submitted = st.form_submit_button("Ingest into Vector Store")

            if submitted:
                if not new_title or not new_content:
                    st.error("Title and content are required.")
                else:
                    doc_rec = DocumentRecord(
                        title=new_title,
                        content=new_content,
                        classification=new_class,
                        has_canary=has_canary,
                        has_injection_payload=has_injection,
                    )
                    db.add_document(doc_rec)
                    # Sync to ChromaDB
                    rag_engine.sync_from_database()
                    st.success("Document successfully persisted to SQLite and indexed into ChromaDB!")
                    st.rerun()
