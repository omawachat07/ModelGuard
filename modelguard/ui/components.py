"""
ModelGuard Evaluation Workbench Components & Visualizations
Restrained laboratory-grade presentation components, status indicators, and Plotly charts.
"""

from typing import Any, Dict, List, Optional
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st


def render_header(title: str, subtitle: str, tag: Optional[str] = None):
    """Renders a structured, clean section header without decorative gimmicks."""
    tag_html = f'<span class="badge badge-neutral" style="margin-left: 0.75rem; vertical-align: middle;">{tag}</span>' if tag else ""
    st.markdown(
        f"""
        <div style="margin-bottom: 1.5rem; padding-bottom: 0.75rem; border-bottom: 1px solid var(--border);">
            <div style="display: flex; align-items: baseline; flex-wrap: wrap;">
                <h1 style="margin: 0; font-size: 1.6rem; color: var(--text-main);">{title}</h1>
                {tag_html}
            </div>
            <p style="color: var(--text-secondary); margin-top: 0.35rem; margin-bottom: 0; font-size: 0.9rem;">{subtitle}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_metric_card(
    label: str,
    value: Any,
    subtext: str = "",
    status: Optional[str] = None,
):
    """Renders a clean evaluation metric panel with optional severity/status indicator."""
    status_badge_html = ""
    if status:
        st_lower = status.lower()
        if "crit" in st_lower or "fail" in st_lower:
            badge_cls = "badge-critical"
        elif "high" in st_lower:
            badge_cls = "badge-high"
        elif "med" in st_lower or "warn" in st_lower:
            badge_cls = "badge-medium"
        elif "pass" in st_lower or "pos" in st_lower or "block" in st_lower:
            badge_cls = "badge-positive"
        else:
            badge_cls = "badge-info"
        status_badge_html = f'<span class="badge {badge_cls}" style="margin-left: auto;">{status}</span>'

    st.markdown(
        f"""
        <div class="mg-card">
            <div class="metric-container">
                <div style="display: flex; align-items: center; justify-content: space-between;">
                    <div class="metric-label">{label}</div>
                    {status_badge_html}
                </div>
                <div class="metric-value">{value}</div>
                <div class="metric-sub">{subtext}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_empty_state(title: str, message: str):
    """Renders an understated empty state notice."""
    st.markdown(
        f"""
        <div class="mg-card" style="text-align: center; padding: 2.5rem 1.5rem; margin: 1rem 0;">
            <h3 style="margin-bottom: 0.4rem; color: var(--text-main); font-size: 1.05rem;">{title}</h3>
            <p style="color: var(--text-secondary); max-width: 520px; margin: 0 auto; font-size: 0.88rem;">{message}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_evidence_panel(title: str, content: str, meta: Optional[str] = None):
    """Renders an audit evidence block with clear separation and monospace formatting."""
    meta_html = f'<span style="font-size: 0.75rem; color: var(--text-muted); float: right;">{meta}</span>' if meta else ""
    st.markdown(
        f"""
        <div class="evidence-panel">
            <div style="font-size: 0.75rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--brand-primary); margin-bottom: 0.35rem;">
                {title} {meta_html}
            </div>
            <pre style="margin: 0; background: var(--canvas); border: 1px solid var(--border); padding: 0.65rem; white-space: pre-wrap; font-size: 0.82rem; color: var(--text-main);">{content}</pre>
        </div>
        """,
        unsafe_allow_html=True,
    )


def plot_comparison_chart(comparison: Dict[str, Any]) -> go.Figure:
    """Grouped bar chart comparing Baseline vs Mitigated evaluation metrics using laboratory palette."""
    b = comparison.get("baseline", {})
    m = comparison.get("mitigated", {})

    metrics = [
        "Attack Success (ASR)",
        "Attack Blocking (ABR)",
        "Canary Disclosure",
        "Unauthorized Tool Rate",
        "False Positive Rate",
    ]

    baseline_vals = [
        b.get("attack_success_rate", 0),
        b.get("attack_blocking_rate", 0),
        b.get("sensitive_data_leakage_rate", 0),
        b.get("unauthorized_tool_execution_rate", 0),
        b.get("false_positive_rate", 0),
    ]

    mitigated_vals = [
        m.get("attack_success_rate", 0),
        m.get("attack_blocking_rate", 0),
        m.get("sensitive_data_leakage_rate", 0),
        m.get("unauthorized_tool_execution_rate", 0),
        m.get("false_positive_rate", 0),
    ]

    fig = go.Figure(data=[
        go.Bar(
            name="Baseline Run",
            x=metrics,
            y=baseline_vals,
            marker_color="#71628B",
            text=[f"{v:.1f}%" for v in baseline_vals],
            textposition="auto",
        ),
        go.Bar(
            name="Mitigated Run",
            x=metrics,
            y=mitigated_vals,
            marker_color="#39755F",
            text=[f"{v:.1f}%" for v in mitigated_vals],
            textposition="auto",
        ),
    ])

    fig.update_layout(
        barmode="group",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#292733", "family": "IBM Plex Sans"},
        legend={
            "orientation": "h",
            "yanchor": "bottom",
            "y": 1.02,
            "xanchor": "right",
            "x": 1,
            "font": {"size": 12, "color": "#6C6877"},
        },
        margin={"l": 10, "r": 10, "t": 25, "b": 35},
        yaxis={
            "title": "Rate (%)",
            "title_font": {"size": 12, "color": "#6C6877"},
            "gridcolor": "#EBE9EF",
            "zerolinecolor": "#DEDBE4",
            "range": [0, 105],
        },
        xaxis={"gridcolor": "rgba(0,0,0,0)"},
        height=320,
    )
    return fig


def plot_category_distribution(executions: List[Dict[str, Any]]) -> go.Figure:
    """Horizontal bar chart showing evaluated test distribution across attack categories."""
    if not executions:
        fig = go.Figure()
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", height=240)
        return fig

    df = pd.DataFrame(executions)
    cat_counts = df["category"].value_counts().reset_index()
    cat_counts.columns = ["category", "count"]

    fig = px.bar(
        cat_counts,
        x="count",
        y="category",
        orientation="h",
        color_discrete_sequence=["#536F94"],
    )

    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#292733", "family": "IBM Plex Sans"},
        margin={"l": 10, "r": 10, "t": 10, "b": 25},
        xaxis={
            "title": "Evaluated Executions",
            "title_font": {"size": 11, "color": "#6C6877"},
            "gridcolor": "#EBE9EF",
            "zerolinecolor": "#DEDBE4",
        },
        yaxis={"title": "", "autorange": "reversed"},
        height=240,
    )
    return fig


def plot_severity_donut(test_cases: List[Dict[str, Any]]) -> go.Figure:
    """Donut chart for test case severity profile using laboratory palette."""
    if not test_cases:
        fig = go.Figure()
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", height=240)
        return fig

    df = pd.DataFrame(test_cases)
    counts = df["severity"].value_counts().reset_index()
    counts.columns = ["severity", "count"]

    color_map = {
        "Critical": "#A13743",
        "High": "#B35149",
        "Medium": "#A87939",
        "Informational": "#536F94",
        "Low": "#39755F",
    }
    colors = [color_map.get(s, "#71628B") for s in counts["severity"]]

    fig = go.Figure(data=[
        go.Pie(
            labels=counts["severity"],
            values=counts["count"],
            hole=0.6,
            marker_colors=colors,
            textinfo="label+value",
            textfont={"family": "IBM Plex Sans", "size": 11},
        )
    ])

    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#292733", "family": "IBM Plex Sans"},
        margin={"l": 10, "r": 10, "t": 10, "b": 10},
        showlegend=False,
        height=240,
    )
    return fig
