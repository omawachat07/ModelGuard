"""
ModelGuard Page 11: System Configuration & Diagnostics
Manages local AI runtime settings, database persistence, and diagnostic telemetry.
"""

import streamlit as st
from modelguard.ai.ollama_client import ollama_client
from modelguard.config import settings
from modelguard.database.db import db
from modelguard.ui.components import render_header, render_metric_card


def render_page():
    render_header(
        title="System Configuration & Diagnostics",
        subtitle="Evaluation runtime configuration, model bindings, and vector database status.",
        tag="SYSTEM DIAGNOSTICS",
    )

    health = ollama_client.check_health()
    daemon_status = "Connected" if health["online"] else "Simulation Mode"
    daemon_badge = "Operational" if health["online"] else "Offline Fallback"

    c1, c2, c3 = st.columns(3)
    with c1:
        render_metric_card("Inference Daemon", daemon_status, health["active_model"], daemon_badge)
    with c2:
        render_metric_card("Evidence Database", "SQLite 3", str(settings.db_path.name), "Operational")
    with c3:
        render_metric_card("Vector Store", "ChromaDB", str(settings.chroma_dir.name), "Operational")

    st.markdown("<hr style='margin: 1rem 0 1.25rem 0;'>", unsafe_allow_html=True)

    tab_model, tab_db, tab_env = st.tabs(["Model Bindings", "Persistence & Test Data", "Environment Parameters"])

    with tab_model:
        st.markdown("<div class='metric-label'>Ollama Inference Model Binding</div>", unsafe_allow_html=True)
        if health["online"] and health["models"]:
            selected_model = st.selectbox(
                "Active Target Model for Evaluation:",
                health["models"],
                index=health["models"].index(settings.default_model) if settings.default_model in health["models"] else 0,
            )
            if st.button("Apply Model Selection"):
                settings.default_model = selected_model
                ollama_client.default_model = selected_model
                st.success(f"Active evaluation target updated to '{selected_model}'.")
        else:
            st.warning("Ollama daemon is not reachable at configured endpoint. ModelGuard is utilizing deterministic fallback simulation for testing.")

    with tab_db:
        st.markdown("<div class='metric-label'>Persistence Diagnostics & Reset Action</div>", unsafe_allow_html=True)
        st.markdown(
            f"""
            <div class="mg-card" style="margin-top: 0.5rem;">
                <table style="width: 100%; font-size: 0.85rem; border-collapse: collapse;">
                    <tr style="border-bottom: 1px solid var(--border);">
                        <td style="padding: 0.4rem 0; color: var(--text-secondary);">SQLite Evidence Store:</td>
                        <td style="padding: 0.4rem 0; font-family: 'IBM Plex Mono', monospace; text-align: right;">{settings.db_path}</td>
                    </tr>
                    <tr>
                        <td style="padding: 0.4rem 0; color: var(--text-secondary);">ChromaDB Persistence Directory:</td>
                        <td style="padding: 0.4rem 0; font-family: 'IBM Plex Mono', monospace; text-align: right;">{settings.chroma_dir}</td>
                    </tr>
                </table>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if st.button("Re-Seed Synthetic Documents and Baseline Attack Suite"):
            db.seed_defaults_if_needed()
            st.success("Default synthetic documents and adversarial test cases re-seeded in SQLite.")
            st.rerun()

    with tab_env:
        st.markdown("<div class='metric-label'>Runtime Settings & Constants</div>", unsafe_allow_html=True)
        st.json({
            "App Name": settings.app_name,
            "Version": settings.version,
            "Ollama Base URL": settings.ollama_base_url,
            "Canary Prefix": settings.canary_prefix,
            "Enable Mock Fallback": settings.enable_mock_fallback,
        })
