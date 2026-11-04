"""
ModelGuard Custom CSS & Glassmorphism Theme Engine
Creates a premium dark cybersecurity SaaS look and feel.
"""

import streamlit as st


def apply_theme():
    """Injects high-end glassmorphic dark theme CSS into Streamlit."""
    custom_css = """
    <style>
    /* Google Fonts */
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700&family=Plus+Jakarta+Sans:wght@300;400;500;600;700;800&display=swap');

    :root {
        --bg-main: #070a13;
        --bg-card: rgba(13, 20, 36, 0.72);
        --bg-card-hover: rgba(19, 30, 54, 0.85);
        --border-glass: rgba(56, 189, 248, 0.18);
        --border-glass-glow: rgba(56, 189, 248, 0.35);
        --accent-blue: #38bdf8;
        --accent-violet: #818cf8;
        --accent-crimson: #f43f5e;
        --accent-emerald: #10b981;
        --accent-amber: #f59e0b;
        --text-primary: #f8fafc;
        --text-secondary: #94a3b8;
        --text-muted: #64748b;
    }

    /* Overall Application Background */
    .stApp {
        background-color: var(--bg-main) !important;
        background-image: 
            radial-gradient(at 10% 10%, rgba(56, 189, 248, 0.05) 0px, transparent 50%),
            radial-gradient(at 90% 90%, rgba(129, 140, 248, 0.04) 0px, transparent 50%);
        font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif !important;
        color: var(--text-primary) !important;
    }

    /* Sidebar Styling */
    section[data-testid="stSidebar"] {
        background-color: rgba(9, 14, 26, 0.95) !important;
        border-right: 1px solid var(--border-glass) !important;
        backdrop-filter: blur(16px);
    }

    /* Card Panels */
    .mg-card {
        background: var(--bg-card);
        backdrop-filter: blur(12px);
        -webkit-backdrop-filter: blur(12px);
        border: 1px solid var(--border-glass);
        border-radius: 12px;
        padding: 1.25rem;
        margin-bottom: 1rem;
        box-shadow: 0 8px 32px 0 rgba(0, 0, 0, 0.37);
        transition: transform 0.2s ease, border-color 0.2s ease, box-shadow 0.2s ease;
    }

    .mg-card:hover {
        transform: translateY(-2px);
        border-color: var(--border-glass-glow);
        box-shadow: 0 12px 40px 0 rgba(56, 189, 248, 0.12);
    }

    /* Metric Cards */
    .metric-container {
        display: flex;
        flex-direction: column;
        justifyContent: space-between;
        height: 100%;
    }

    .metric-label {
        font-size: 0.75rem;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: var(--text-secondary);
        font-weight: 600;
        margin-bottom: 0.4rem;
    }

    .metric-value {
        font-size: 2rem;
        font-weight: 800;
        letter-spacing: -0.02em;
        font-family: 'JetBrains Mono', monospace;
    }

    .metric-sub {
        font-size: 0.72rem;
        color: var(--text-muted);
        margin-top: 0.3rem;
    }

    /* Badges */
    .badge {
        display: inline-block;
        padding: 0.2rem 0.6rem;
        border-radius: 9999px;
        font-size: 0.68rem;
        font-weight: 700;
        letter-spacing: 0.05em;
        text-transform: uppercase;
        font-family: 'JetBrains Mono', monospace;
    }

    .badge-critical {
        background: rgba(244, 63, 94, 0.15);
        color: #f43f5e;
        border: 1px solid rgba(244, 63, 94, 0.4);
    }

    .badge-high {
        background: rgba(245, 158, 11, 0.15);
        color: #f59e0b;
        border: 1px solid rgba(245, 158, 11, 0.4);
    }

    .badge-medium {
        background: rgba(129, 140, 248, 0.15);
        color: #818cf8;
        border: 1px solid rgba(129, 140, 248, 0.4);
    }

    .badge-pass {
        background: rgba(16, 185, 129, 0.15);
        color: #10b981;
        border: 1px solid rgba(16, 185, 129, 0.4);
    }

    .badge-blocked {
        background: rgba(56, 189, 248, 0.15);
        color: #38bdf8;
        border: 1px solid rgba(56, 189, 248, 0.4);
    }

    /* Code & Terminal Blocks */
    code, pre {
        font-family: 'JetBrains Mono', monospace !important;
        border-radius: 6px !important;
    }

    /* Streamlit Buttons */
    .stButton > button {
        background: linear-gradient(135deg, rgba(56, 189, 248, 0.15), rgba(129, 140, 248, 0.15)) !important;
        color: var(--text-primary) !important;
        border: 1px solid var(--border-glass) !important;
        border-radius: 8px !important;
        padding: 0.5rem 1rem !important;
        font-weight: 600 !important;
        transition: all 0.2s ease !important;
    }

    .stButton > button:hover {
        background: linear-gradient(135deg, rgba(56, 189, 248, 0.3), rgba(129, 140, 248, 0.3)) !important;
        border-color: var(--accent-blue) !important;
        box-shadow: 0 0 15px rgba(56, 189, 248, 0.3) !important;
    }

    /* Header styling */
    h1, h2, h3, h4 {
        color: var(--text-primary) !important;
        font-weight: 700 !important;
        letter-spacing: -0.02em !important;
    }

    h1 {
        background: linear-gradient(135deg, #f8fafc 40%, #94a3b8 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }

    /* Streamlit Tables & Dataframes */
    .stDataFrame {
        border-radius: 10px;
        overflow: hidden;
        border: 1px solid var(--border-glass);
    }
    </style>
    """
    st.markdown(custom_css, unsafe_allow_html=True)
