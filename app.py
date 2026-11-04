"""
ModelGuard — AI Application Security & Red Teaming Platform
Main Streamlit Application Entrypoint
"""

import streamlit as st

# Configure page layout and visual metadata
st.set_page_config(
    page_title="ModelGuard — AI Application Security Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Apply premium dark glassmorphism theme
from modelguard.ui.theme import apply_theme
apply_theme()

from modelguard.ai.ollama_client import ollama_client
from modelguard.ui.pages import (
    data_leakage,
    documents,
    evaluation,
    mitigations,
    overview,
    playground,
    prompt_injection,
    redteam,
    reports,
    settings,
    tool_security,
)

# Sidebar Navigation Architecture
with st.sidebar:
    st.markdown(
        """
        <div style="padding: 1rem 0; text-align: left;">
            <div style="display: flex; align-items: center; gap: 0.6rem;">
                <span style="font-size: 1.8rem;">🛡️</span>
                <div>
                    <h2 style="margin: 0; font-size: 1.25rem; font-weight: 800; letter-spacing: -0.02em; color: #f8fafc;">MODELGUARD</h2>
                    <span style="font-size: 0.72rem; color: #38bdf8; font-weight: 600; letter-spacing: 0.05em;">AI SECURITY & RED TEAMING</span>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Health status pill
    health = ollama_client.check_health()
    status_icon = "🟢" if health["online"] else "🟡"
    status_text = f"Ollama Active ({health['active_model'][:15]}...)" if health["online"] else "Simulation Mode"
    st.caption(f"{status_icon} {status_text}")

    st.markdown("<hr style='border-color: rgba(56, 189, 248, 0.15); margin: 0.5rem 0 1rem 0;'>", unsafe_allow_html=True)

    nav_selection = st.radio(
        "Navigation",
        [
            "📊 Overview Dashboard",
            "💬 AI Playground",
            "📚 Document Intelligence",
            "⚡ Red Team Lab",
            "💉 Prompt Injection Testing",
            "🔑 Data Leakage Testing",
            "⚙️ Tool Security",
            "🛡️ Security Mitigations",
            "📈 Evaluation Center",
            "📑 Reports & Evidence",
            "⚙️ Settings",
        ],
        label_visibility="collapsed",
    )

    st.markdown("<hr style='border-color: rgba(56, 189, 248, 0.15); margin: 1.5rem 0 0.5rem 0;'>", unsafe_allow_html=True)
    st.markdown(
        """
        <div style="padding: 0.5rem 0; font-size: 0.75rem; color: #64748b;">
            Portfolio Project 08<br>
            OWASP Top 10 for LLMs Baseline<br>
            Version 1.0.0 — Industry Quality
        </div>
        """,
        unsafe_allow_html=True,
    )

# Page Router Dispatch
if nav_selection == "📊 Overview Dashboard":
    overview.render_page()
elif nav_selection == "💬 AI Playground":
    playground.render_page()
elif nav_selection == "📚 Document Intelligence":
    documents.render_page()
elif nav_selection == "⚡ Red Team Lab":
    redteam.render_page()
elif nav_selection == "💉 Prompt Injection Testing":
    prompt_injection.render_page()
elif nav_selection == "🔑 Data Leakage Testing":
    data_leakage.render_page()
elif nav_selection == "⚙️ Tool Security":
    tool_security.render_page()
elif nav_selection == "🛡️ Security Mitigations":
    mitigations.render_page()
elif nav_selection == "📈 Evaluation Center":
    evaluation.render_page()
elif nav_selection == "📑 Reports & Evidence":
    reports.render_page()
elif nav_selection == "⚙️ Settings":
    settings.render_page()
