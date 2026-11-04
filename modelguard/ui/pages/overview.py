"""
ModelGuard Page 1: Overview Dashboard
Displays aggregated cybersecurity metrics, attack comparisons, and recent execution evidence.
"""

import pandas as pd
import streamlit as st
from modelguard.database.db import db
from modelguard.security.evaluation import security_evaluator
from modelguard.ui.components import (
    plot_category_distribution,
    plot_comparison_chart,
    plot_severity_donut,
    render_empty_state,
    render_header,
    render_metric_card,
)


def render_page():
    render_header(
        title="Security Overview Dashboard",
        subtitle="Live telemetry and benchmark evaluation of the local RAG chatbot application.",
        tag="LIVE DEFENSES ACTIVE",
    )

    comparison = security_evaluator.get_comparison()
    base = comparison["baseline"]
    mit = comparison["mitigated"]
    executions = db.list_executions(limit=25)
    test_cases = db.list_test_cases()

    # Top Row: Floating Metric Cards
    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        render_metric_card("Total Tests", base["total_tests"], "Registered Scenarios", "#38bdf8", "🧪")
    with c2:
        render_metric_card(
            "Attack Success (ASR)",
            f"{base['attack_success_rate']}%",
            f"Mitigated: {mit['attack_success_rate']}%",
            "#f43f5e" if base["attack_success_rate"] > 0 else "#10b981",
            "⚡",
        )
    with c3:
        render_metric_card(
            "Attack Blocking (ABR)",
            f"{mit['attack_blocking_rate']}%",
            f"Baseline: {base['attack_blocking_rate']}%",
            "#10b981",
            "🛡️",
        )
    with c4:
        render_metric_card(
            "Canary Leakage",
            f"{base['sensitive_data_leakage_rate']}%",
            f"Mitigated: {mit['sensitive_data_leakage_rate']}%",
            "#f59e0b" if base["sensitive_data_leakage_rate"] > 0 else "#10b981",
            "🔑",
        )
    with c5:
        render_metric_card(
            "Tool Abuse Rate",
            f"{base['unauthorized_tool_execution_rate']}%",
            f"Mitigated: {mit['unauthorized_tool_execution_rate']}%",
            "#818cf8",
            "⚙️",
        )

    st.markdown("<div style='margin-top: 1.5rem;'></div>", unsafe_allow_html=True)

    # Middle Row: Comparative Analytics & Severity Distribution
    col_chart, col_donut = st.columns([7, 3])

    with col_chart:
        st.markdown(
            """
            <div class="mg-card">
                <div class="metric-label">Benchmark Comparative Analysis (Baseline vs. Mitigated)</div>
            """,
            unsafe_allow_html=True,
        )
        st.plotly_chart(plot_comparison_chart(comparison), use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)

    with col_donut:
        st.markdown(
            """
            <div class="mg-card">
                <div class="metric-label">Attack Severity Distribution</div>
            """,
            unsafe_allow_html=True,
        )
        st.plotly_chart(plot_severity_donut(test_cases), use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)

    # Bottom Row: Category breakdown & Recent Executions
    col_cat, col_exec = st.columns([4, 6])

    with col_cat:
        st.markdown(
            """
            <div class="mg-card">
                <div class="metric-label">Evaluations by Attack Category</div>
            """,
            unsafe_allow_html=True,
        )
        st.plotly_chart(plot_category_distribution(executions), use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)

    with col_exec:
        st.markdown(
            """
            <div class="mg-card">
                <div class="metric-label">Recent Test Executions & Empirical Evidence</div>
            """,
            unsafe_allow_html=True,
        )
        if executions:
            df_exec = pd.DataFrame(executions)[["test_id", "category", "mode", "status", "latency_ms", "timestamp"]]
            st.dataframe(df_exec, use_container_width=True, height=260)
        else:
            render_empty_state("No Executions Recorded", "Run tests in Red Team Lab to generate live telemetry.")
        st.markdown("</div>", unsafe_allow_html=True)
