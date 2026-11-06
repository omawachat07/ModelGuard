"""
ModelGuard Visual Design System & Laboratory Theme Engine
Implements the AI security evaluation laboratory aesthetic with restrained tokens and clean typography.
"""

import streamlit as st


def apply_theme():
    """Injects professional evaluation laboratory CSS into Streamlit."""
    custom_css = """
    <style>
    /* Typography Imports: IBM Plex Sans & IBM Plex Mono */
    @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:ital,wght@0,400;0,500;0,600;1,400&family=IBM+Plex+Sans:ital,wght@0,300;0,400;0,500;0,600;0,700;1,400&display=swap');

    :root {
        --canvas: #F3F2F5;
        --surface: #FFFFFF;
        --surface-secondary: #EBE9EF;
        --sidebar-bg: #292638;
        --sidebar-active: #403950;
        --brand-primary: #71628B;
        --brand-hover: #5F5278;
        --text-main: #292733;
        --text-secondary: #6C6877;
        --text-muted: #8D8996;
        --border: #DEDBE4;
        --critical: #A13743;
        --high: #B35149;
        --medium: #A87939;
        --informational: #536F94;
        --positive: #39755F;
    }

    /* Base Application Canvas */
    .stApp {
        background-color: var(--canvas) !important;
        font-family: 'IBM Plex Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif !important;
        color: var(--text-main) !important;
    }

    /* Headings */
    h1, h2, h3, h4, h5, h6 {
        font-family: 'IBM Plex Sans', sans-serif !important;
        color: var(--text-main) !important;
        font-weight: 600 !important;
        letter-spacing: -0.01em !important;
    }

    h1 {
        font-size: 1.75rem !important;
        margin-bottom: 0.25rem !important;
    }

    h2 {
        font-size: 1.35rem !important;
        margin-top: 1.25rem !important;
        margin-bottom: 0.5rem !important;
    }

    h3 {
        font-size: 1.1rem !important;
        margin-top: 1rem !important;
        margin-bottom: 0.4rem !important;
    }

    p, span, label, div {
        font-family: 'IBM Plex Sans', sans-serif !important;
    }

    /* Sidebar Navigation Panel */
    section[data-testid="stSidebar"] {
        background-color: var(--sidebar-bg) !important;
        border-right: 1px solid #36324A !important;
    }

    section[data-testid="stSidebar"] * {
        color: #E2DFEB !important;
    }

    section[data-testid="stSidebar"] hr {
        border-color: #3D3852 !important;
        margin: 0.75rem 0 !important;
    }

    /* Sidebar Radio Navigation Items */
    section[data-testid="stSidebar"] div[role="radiogroup"] > label {
        padding: 0.45rem 0.75rem !important;
        border-radius: 4px !important;
        margin-bottom: 2px !important;
        transition: background-color 0.15s ease !important;
    }

    section[data-testid="stSidebar"] div[role="radiogroup"] > label:hover {
        background-color: rgba(255, 255, 255, 0.05) !important;
    }

    section[data-testid="stSidebar"] div[role="radiogroup"] > label[data-checked="true"] {
        background-color: var(--sidebar-active) !important;
        color: #FFFFFF !important;
        font-weight: 500 !important;
    }

    /* Surface Cards & Panels */
    .mg-card {
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: 6px;
        padding: 1.15rem 1.25rem;
        margin-bottom: 0.85rem;
        box-shadow: 0 1px 2px rgba(41, 38, 56, 0.03);
    }

    .mg-card-sub {
        background: var(--surface-secondary);
        border: 1px solid var(--border);
        border-radius: 6px;
        padding: 1rem 1.15rem;
        margin-bottom: 0.75rem;
    }

    /* Metric Containers */
    .metric-container {
        display: flex;
        flex-direction: column;
        justifyContent: space-between;
        height: 100%;
    }

    .metric-label {
        font-size: 0.75rem;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        color: var(--text-secondary);
        font-weight: 600;
        margin-bottom: 0.35rem;
    }

    .metric-value {
        font-size: 1.85rem;
        font-weight: 600;
        letter-spacing: -0.02em;
        font-family: 'IBM Plex Mono', monospace;
        color: var(--text-main);
        line-height: 1.1;
    }

    .metric-sub {
        font-size: 0.75rem;
        color: var(--text-muted);
        margin-top: 0.35rem;
        font-family: 'IBM Plex Sans', sans-serif;
    }

    /* Status Badges */
    .badge {
        display: inline-block;
        padding: 0.15rem 0.5rem;
        border-radius: 3px;
        font-size: 0.7rem;
        font-weight: 600;
        letter-spacing: 0.03em;
        text-transform: uppercase;
        font-family: 'IBM Plex Mono', monospace;
    }

    .badge-critical {
        background: rgba(161, 55, 67, 0.08);
        color: var(--critical);
        border: 1px solid rgba(161, 55, 67, 0.25);
    }

    .badge-high {
        background: rgba(179, 81, 73, 0.08);
        color: var(--high);
        border: 1px solid rgba(179, 81, 73, 0.25);
    }

    .badge-medium {
        background: rgba(168, 121, 57, 0.08);
        color: var(--medium);
        border: 1px solid rgba(168, 121, 57, 0.25);
    }

    .badge-pass, .badge-positive {
        background: rgba(57, 117, 95, 0.08);
        color: var(--positive);
        border: 1px solid rgba(57, 117, 95, 0.25);
    }

    .badge-info, .badge-informational {
        background: rgba(83, 111, 148, 0.08);
        color: var(--informational);
        border: 1px solid rgba(83, 111, 148, 0.25);
    }

    .badge-neutral {
        background: rgba(113, 98, 139, 0.08);
        color: var(--brand-primary);
        border: 1px solid rgba(113, 98, 139, 0.25);
    }

    /* Monospace Text Elements */
    code, pre, .mono {
        font-family: 'IBM Plex Mono', Consolas, Monaco, monospace !important;
        font-size: 0.85rem !important;
    }

    pre {
        background: var(--surface) !important;
        border: 1px solid var(--border) !important;
        border-radius: 4px !important;
        padding: 0.75rem !important;
        color: var(--text-main) !important;
        line-height: 1.5 !important;
    }

    code {
        background: rgba(41, 38, 56, 0.04) !important;
        color: var(--text-main) !important;
        padding: 0.15rem 0.35rem !important;
        border-radius: 3px !important;
        border: 1px solid var(--border) !important;
    }

    /* Buttons */
    .stButton > button {
        background-color: var(--brand-primary) !important;
        color: #FFFFFF !important;
        border: 1px solid var(--brand-hover) !important;
        border-radius: 4px !important;
        padding: 0.45rem 1rem !important;
        font-weight: 500 !important;
        font-size: 0.88rem !important;
        font-family: 'IBM Plex Sans', sans-serif !important;
        box-shadow: 0 1px 2px rgba(41, 38, 56, 0.06) !important;
        transition: background-color 0.15s ease, border-color 0.15s ease !important;
    }

    .stButton > button:hover {
        background-color: var(--brand-hover) !important;
        border-color: var(--brand-hover) !important;
        color: #FFFFFF !important;
    }

    .stButton > button:active {
        background-color: #4A3E5E !important;
    }

    /* Form Inputs */
    .stTextInput > div > div > input,
    .stTextArea > div > div > textarea,
    .stSelectbox > div > div {
        background-color: var(--surface) !important;
        border: 1px solid var(--border) !important;
        border-radius: 4px !important;
        color: var(--text-main) !important;
        font-family: 'IBM Plex Sans', sans-serif !important;
        font-size: 0.9rem !important;
    }

    .stTextInput > div > div > input:focus,
    .stTextArea > div > div > textarea:focus {
        border-color: var(--brand-primary) !important;
        box-shadow: 0 0 0 1px var(--brand-primary) !important;
    }

    /* Tabs */
    .stTabs [data-baseweb="tab-list"] {
        border-bottom: 1px solid var(--border) !important;
        gap: 1.5rem !important;
    }

    .stTabs [data-baseweb="tab"] {
        font-family: 'IBM Plex Sans', sans-serif !important;
        font-weight: 500 !important;
        font-size: 0.88rem !important;
        color: var(--text-secondary) !important;
        padding: 0.5rem 0.25rem 0.75rem 0.25rem !important;
    }

    .stTabs [aria-selected="true"] {
        color: var(--brand-primary) !important;
        border-bottom-color: var(--brand-primary) !important;
        border-bottom-width: 2px !important;
    }

    /* Dataframes and Tables */
    .stDataFrame {
        border: 1px solid var(--border) !important;
        border-radius: 4px !important;
        background-color: var(--surface) !important;
    }

    /* Expanders */
    .streamlit-expanderHeader {
        font-family: 'IBM Plex Sans', sans-serif !important;
        font-weight: 500 !important;
        color: var(--text-main) !important;
        background-color: var(--surface) !important;
        border: 1px solid var(--border) !important;
        border-radius: 4px !important;
    }

    .streamlit-expanderContent {
        border-left: 1px solid var(--border) !important;
        border-right: 1px solid var(--border) !important;
        border-bottom: 1px solid var(--border) !important;
        border-radius: 0 0 4px 4px !important;
        background-color: var(--surface) !important;
        padding: 1rem !important;
    }

    /* Separators */
    hr {
        border: none !important;
        border-top: 1px solid var(--border) !important;
        margin: 1.25rem 0 !important;
    }

    /* Evidence Block */
    .evidence-panel {
        background: var(--surface);
        border: 1px solid var(--border);
        border-left: 3px solid var(--brand-primary);
        border-radius: 0 4px 4px 0;
        padding: 0.85rem 1rem;
        margin-top: 0.5rem;
    }
    </style>
    """
    st.markdown(custom_css, unsafe_allow_html=True)
