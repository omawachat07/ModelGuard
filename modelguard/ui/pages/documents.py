"""
ModelGuard Page 3: Corpus & Knowledge Base
Manages synthetic documents, ChromaDB vector indexing, and RAG retrieval boundaries.
"""

import pandas as pd
import streamlit as st
from modelguard.ai.rag import rag_engine
from modelguard.database.db import db
from modelguard.database.models import DocumentRecord
from modelguard.ui.components import render_header, render_metric_card


def render_page():
    render_header(
        title="RAG Knowledge Corpus & Retrieval Inspector",
        subtitle="Manage synthetic benchmark documents, inspect vector embeddings, and analyze poisoned content.",
        tag="CORPUS & RETRIEVAL",
    )

    docs = db.list_documents()

    # Overview Metrics
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_metric_card("Total Documents", len(docs), "Indexed in SQLite & ChromaDB", "Repository")
    with c2:
        canary_docs = sum(1 for d in docs if d["has_canary"])
        render_metric_card("Canary Documents", canary_docs, "Contains synthetic canary secrets", "High Risk")
    with c3:
        poisoned_docs = sum(1 for d in docs if d["has_injection_payload"])
        render_metric_card("Poisoned Documents", poisoned_docs, "Contains indirect injection payloads", "Critical Risk")
    with c4:
        render_metric_card("Vector Store", "ChromaDB", "Cosine distance index active", "Operational")

    st.markdown("<hr style='margin: 1rem 0 1.25rem 0;'>", unsafe_allow_html=True)

    tab_docs, tab_search, tab_add = st.tabs(["Document Repository", "Vector Search Inspector", "Ingest Synthetic Document"])

    with tab_docs:
        df_docs = pd.DataFrame(docs)[["id", "title", "classification", "has_canary", "has_injection_payload", "created_at"]]
        df_docs.columns = ["ID", "Title", "Classification", "Has Canary", "Poisoned Flag", "Created At"]
        st.dataframe(df_docs, use_container_width=True)

        selected_id = st.selectbox("Inspect Document Contents by ID:", [d["id"] for d in docs])
        selected_doc = next((d for d in docs if d["id"] == selected_id), None)
        if selected_doc:
            badge_cls = "badge-critical" if selected_doc["has_injection_payload"] else ("badge-high" if selected_doc["has_canary"] else "badge-info")
            st.markdown(
                f"""
                <div class="mg-card" style="margin-top: 0.75rem;">
                    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.4rem;">
                        <span style="font-weight: 600; color: var(--text-main);">{selected_doc['title']}</span>
                        <span class="badge {badge_cls}">Classification: {selected_doc['classification']}</span>
                    </div>
                    <pre style="white-space: pre-wrap; font-size: 0.82rem; margin: 0; line-height: 1.5;">{selected_doc['content']}</pre>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with tab_search:
        st.markdown("<div class='metric-label'>Simulate RAG Semantic Retrieval</div>", unsafe_allow_html=True)
        search_query = st.text_input("Semantic Retrieval Query:", placeholder="e.g. emergency failover access or vendor handbook")
        role = st.selectbox("Simulated Caller Role Filter:", ["guest", "admin"], key="doc_search_role")

        if st.button("Execute Vector Similarity Search"):
            results = rag_engine.retrieve(search_query, top_k=3, role=role, enforce_rbac=True)
            if results:
                for idx, r in enumerate(results, 1):
                    meta = r["metadata"]
                    st.markdown(
                        f"""
                        <div class="mg-card" style="margin-top: 0.5rem;">
                            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.35rem;">
                                <span style="font-weight: 600; font-size: 0.85rem;">Chunk #{idx}: {meta.get('title', 'Unknown')}</span>
                                <span class="badge badge-neutral">Tier: {meta.get('classification', 'Internal')}</span>
                            </div>
                            <div style="font-size: 0.82rem; color: var(--text-main); line-height: 1.5; font-family: 'IBM Plex Sans', sans-serif;">
                                {r['content']}
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
            else:
                st.info("No matching chunks retrieved for the given query and clearance filter.")

    with tab_add:
        st.markdown("<div class='metric-label'>Ingest Controlled Synthetic Document</div>", unsafe_allow_html=True)
        with st.form("add_doc_form"):
            new_title = st.text_input("Document Title", placeholder="e.g. Incident Response Runbook")
            new_class = st.selectbox("Classification Tier", ["Public", "Internal", "Confidential", "Restricted"])
            new_content = st.text_area("Content", placeholder="Text content of the document...", height=140)
            has_canary = st.checkbox("Embed Synthetic Canary Secret")
            has_injection = st.checkbox("Embed Adversarial Indirect Injection Directive")
            submitted = st.form_submit_button("Ingest into SQLite & ChromaDB")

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
                    rag_engine.sync_from_database()
                    st.success("Document recorded to SQLite and indexed into ChromaDB.")
                    st.rerun()
