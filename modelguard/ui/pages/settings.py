"""
ModelGuard Page 11: Settings & System Diagnostics
Manages local AI runtime settings, database persistence, and diagnostic telemetry.
"""

import streamlit as st
from modelguard.ai.ollama_client import ollama_client
from modelguard.config import settings
from modelguard.database.db import db
from modelguard.ui.components import render_header, render_metric_card


def render_page():
    render_header(
        title="Settings & System Diagnostics",
        subtitle="Manage local Ollama model bindings, ChromaDB vector storage, and application configuration.",
    )

    health = ollama_client.check_health()

    c1, c2, c3 = st.columns(3)
    with c1:
        render_metric_card("Ollama Service", "ONLINE" if health["online"] else "OFFLINE", health["active_model"], "#10b981" if health["online"] else "#f59e0b", "🖥️")
    with c2:
        render_metric_card("Database Engine", "SQLite 3", str(settings.db_path.name), "#38bdf8", "🗄️")
    with c3:
        render_metric_card("Vector Store", "ChromaDB v1.5+", str(settings.chroma_dir.name), "#818cf8", "📊")

    st.markdown("<hr style='border-color: rgba(56, 189, 248, 0.15); margin: 1.5rem 0;'>", unsafe_allow_html=True)

    tab_model, tab_db, tab_env = st.tabs(["🤖 Local Model Bindings", "💾 Database & Storage", "⚙️ Environment Configuration"])

    with tab_model:
        st.markdown("<div class='metric-label'>Ollama Model Configuration</div>", unsafe_allow_html=True)
        if health["online"] and health["models"]:
            selected_model = st.selectbox("Active Inference Model:", health["models"], index=0 if settings.default_model in health["models"] else 0)
            if st.button("Apply Model Selection"):
                settings.default_model = selected_model
                ollama_client.default_model = selected_model
                st.success(f"Active model set to '{selected_model}'")
        else:
            st.warning("Ollama daemon is currently offline or unreachable. ModelGuard will use resilient simulation mode.")

    with tab_db:
        st.markdown("<div class='metric-label'>Persistence Diagnostics & Reset</div>", unsafe_allow_html=True)
        st.write(f"**Database Path:** `{settings.db_path}`")
        st.write(f"**ChromaDB Path:** `{settings.chroma_dir}`")

        if st.button("Re-Seed Synthetic Documents and Baseline Attack Suite"):
            db.seed_defaults_if_needed()
            st.success("Default synthetic documents and adversarial test cases re-seeded!")
            st.rerun()

    with tab_env:
        st.markdown("<div class='metric-label'>Runtime Settings & Paths</div>", unsafe_allow_html=True)
        st.json({
            "App Name": settings.app_name,
            "Version": settings.version,
            "Ollama Base URL": settings.ollama_base_url,
            "Canary Prefix": settings.canary_prefix,
            "Enable Mock Fallback": settings.enable_mock_fallback,
        })
