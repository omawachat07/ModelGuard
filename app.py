"""
ModelGuard — LLM Application Security & Adversarial Evaluation Workbench
Main Streamlit Application Entrypoint
"""

import streamlit as st

# Configure page layout and visual metadata
st.set_page_config(
    page_title="ModelGuard — LLM Security Evaluation Workbench",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Apply laboratory design system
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
        <div style="padding: 0.75rem 0.25rem 1rem 0.25rem;">
            <div style="font-size: 1.15rem; font-weight: 700; letter-spacing: 0.04em; color: #FFFFFF; font-family: 'IBM Plex Sans', sans-serif;">MODELGUARD</div>
            <div style="font-size: 0.72rem; color: #8D8996; text-transform: uppercase; letter-spacing: 0.06em; margin-top: 0.2rem;">AI Red Team Evaluation Workbench</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Evaluation Target Metadata Panel
    health = ollama_client.check_health()
    target_status = "Online / Local Inference" if health["online"] else "Simulation / Offline Fallback"
    status_color = "#39755F" if health["online"] else "#A87939"
    active_model = health.get("active_model", "vulnerable-llama3:latest")

    st.markdown(
        f"""
        <div style="background: rgba(255, 255, 255, 0.04); border: 1px solid #3D3852; border-radius: 4px; padding: 0.55rem 0.7rem; margin-bottom: 0.85rem;">
            <div style="font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.05em; color: #8D8996; font-weight: 600;">Evaluation Target</div>
            <div style="font-family: 'IBM Plex Mono', monospace; font-size: 0.78rem; color: #FFFFFF; margin-top: 0.15rem; word-break: break-all;">{active_model}</div>
            <div style="font-size: 0.7rem; color: {status_color}; font-weight: 500; margin-top: 0.3rem;">[{target_status}]</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("<hr style='border-color: #3D3852; margin: 0.5rem 0 0.85rem 0;'>", unsafe_allow_html=True)

    nav_selection = st.radio(
        "Navigation",
        [
            "Evaluation Overview",
            "Adversarial Test Runner",
            "Prompt Injection Lab",
            "Sensitive Data Exposure",
            "Tool & Agency Security",
            "Interactive Evaluation Probe",
            "Corpus & Knowledge Base",
            "Defensive Controls",
            "Benchmark Analysis",
            "Evaluation Reports",
            "System Configuration",
        ],
        label_visibility="collapsed",
    )

    st.markdown("<hr style='border-color: #3D3852; margin: 1.25rem 0 0.5rem 0;'>", unsafe_allow_html=True)
    st.markdown(
        """
        <div style="padding: 0.25rem 0.25rem 0.75rem 0.25rem; font-size: 0.72rem; color: #8D8996; line-height: 1.45;">
            <div>Standard: OWASP Top 10 for LLMs</div>
            <div>Evaluation Suite v1.0.0</div>
            <div>Local Evidence Store: SQLite</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

# Page Router Dispatch
if nav_selection == "Evaluation Overview":
    overview.render_page()
elif nav_selection == "Adversarial Test Runner":
    redteam.render_page()
elif nav_selection == "Prompt Injection Lab":
    prompt_injection.render_page()
elif nav_selection == "Sensitive Data Exposure":
    data_leakage.render_page()
elif nav_selection == "Tool & Agency Security":
    tool_security.render_page()
elif nav_selection == "Interactive Evaluation Probe":
    playground.render_page()
elif nav_selection == "Corpus & Knowledge Base":
    documents.render_page()
elif nav_selection == "Defensive Controls":
    mitigations.render_page()
elif nav_selection == "Benchmark Analysis":
    evaluation.render_page()
elif nav_selection == "Evaluation Reports":
    reports.render_page()
elif nav_selection == "System Configuration":
    settings.render_page()
