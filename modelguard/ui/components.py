"""
ModelGuard Reusable UI Components & Plotly Chart Builders
"""

from typing import Any, Dict, List, Optional
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st


def render_header(title: str, subtitle: str, tag: Optional[str] = None):
    tag_html = f'<span class="badge badge-blocked" style="margin-left: 0.75rem;">{tag}</span>' if tag else ""
    st.markdown(
        f"""
        <div style="margin-bottom: 2rem;">
            <div style="display: flex; align-items: center;">
                <h1 style="margin: 0; font-size: 2.2rem;">{title}</h1>
                {tag_html}
            </div>
            <p style="color: var(--text-secondary); margin-top: 0.4rem; font-size: 0.95rem;">{subtitle}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_metric_card(
    label: str,
    value: Any,
    subtext: str = "",
    color: str = "#38bdf8",
    icon: str = "",
):
    st.markdown(
        f"""
        <div class="mg-card">
            <div class="metric-container">
                <div class="metric-label">{icon} {label}</div>
                <div class="metric-value" style="color: {color};">{value}</div>
                <div class="metric-sub">{subtext}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_empty_state(title: str, message: str, icon: str = "🛡️"):
    st.markdown(
        f"""
        <div class="mg-card" style="text-align: center; padding: 3rem 1.5rem; margin: 2rem 0;">
            <div style="font-size: 2.5rem; margin-bottom: 0.75rem;">{icon}</div>
            <h3 style="margin-bottom: 0.5rem; color: #f8fafc;">{title}</h3>
            <p style="color: #94a3b8; max-width: 500px; margin: 0 auto; font-size: 0.9rem;">{message}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def plot_comparison_chart(comparison: Dict[str, Any]) -> go.Figure:
    """Grouped bar chart comparing Baseline vs Mitigated security metrics."""
    b = comparison.get("baseline", {})
    m = comparison.get("mitigated", {})

    metrics = [
        "Attack Success Rate (ASR)",
        "Attack Blocking Rate (ABR)",
        "Sensitive Leakage Rate",
        "Tool Abuse Rate",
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
            name="Baseline (Unmitigated)",
            x=metrics,
            y=baseline_vals,
            marker_color="#f43f5e",
            text=[f"{v}%" for v in baseline_vals],
            textposition="auto",
        ),
        go.Bar(
            name="Mitigated (Hardened)",
            x=metrics,
            y=mitigated_vals,
            marker_color="#38bdf8",
            text=[f"{v}%" for v in mitigated_vals],
            textposition="auto",
        ),
    ])

    fig.update_layout(
        barmode="group",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#94a3b8", "family": "Plus Jakarta Sans"},
        legend={"orientation": "h", "yanchor": "bottom", "y": 1.02, "xanchor": "right", "x": 1},
        margin={"l": 20, "r": 20, "t": 30, "b": 40},
        yaxis={"title": "Percentage (%)", "gridcolor": "rgba(56, 189, 248, 0.1)"},
        xaxis={"gridcolor": "rgba(0,0,0,0)"},
        height=340,
    )
    return fig


def plot_category_distribution(executions: List[Dict[str, Any]]) -> go.Figure:
    """Horizontal bar chart of attacks evaluated per category."""
    if not executions:
        fig = go.Figure()
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", height=260)
        return fig

    df = pd.DataFrame(executions)
    cat_counts = df["category"].value_counts().reset_index()
    cat_counts.columns = ["category", "count"]

    fig = px.bar(
        cat_counts,
        x="count",
        y="category",
        orientation="h",
        color="count",
        color_continuous_scale=["#818cf8", "#38bdf8"],
    )

    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#94a3b8", "family": "Plus Jakarta Sans"},
        margin={"l": 20, "r": 20, "t": 10, "b": 30},
        xaxis={"title": "Test Runs", "gridcolor": "rgba(56, 189, 248, 0.1)"},
        yaxis={"title": "", "autorange": "reversed"},
        coloraxis_showscale=False,
        height=260,
    )
    return fig


def plot_severity_donut(test_cases: List[Dict[str, Any]]) -> go.Figure:
    """Donut chart for test case severity profile."""
    if not test_cases:
        fig = go.Figure()
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", height=260)
        return fig

    df = pd.DataFrame(test_cases)
    counts = df["severity"].value_counts().reset_index()
    counts.columns = ["severity", "count"]

    color_map = {
        "Critical": "#f43f5e",
        "High": "#f59e0b",
        "Medium": "#818cf8",
        "Low": "#10b981",
        "Informational": "#38bdf8",
    }
    colors = [color_map.get(s, "#38bdf8") for s in counts["severity"]]

    fig = go.Figure(data=[
        go.Pie(
            labels=counts["severity"],
            values=counts["count"],
            hole=0.65,
            marker_colors=colors,
            textinfo="label+value",
        )
    ])

    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#94a3b8", "family": "Plus Jakarta Sans"},
        margin={"l": 10, "r": 10, "t": 10, "b": 10},
        showlegend=False,
        height=260,
    )
    return fig
