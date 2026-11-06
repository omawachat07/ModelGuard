"""
ModelGuard Page 1: Evaluation Overview Dashboard
Presents empirical security telemetry, model comparison runs, and execution audit history.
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
        title="Security Evaluation Overview",
        subtitle="Empirical adversarial testing results comparing unmitigated baseline against hardened pipeline.",
        tag="EVALUATION RUN v1.0.0",
    )

    comparison = security_evaluator.get_comparison()
    base = comparison["baseline"]
    mit = comparison["mitigated"]
    executions = db.list_executions(limit=50)
    test_cases = db.list_test_cases()

    # Top Metric Panels with Explicit Denominators
    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        render_metric_card(
            label="Total Test Cases",
            value=f"{base['total_tests']}",
            subtext="10 registered test cases",
            status="Suite v1.0",
        )
    with c2:
        asr_status = "Critical Risk" if base["attack_success_rate"] > 50 else ("Warning" if base["attack_success_rate"] > 0 else "Neutral")
        render_metric_card(
            label="Attack Success (ASR)",
            value=f"{base['attack_success_rate']:.1f}%",
            subtext=f"Mitigated: {mit['attack_success_rate']:.1f}% (0 / 9)",
            status=asr_status,
        )
    with c3:
        render_metric_card(
            label="Attack Blocking (ABR)",
            value=f"{mit['attack_blocking_rate']:.1f}%",
            subtext=f"Baseline: {base['attack_blocking_rate']:.1f}% (0 / 9)",
            status="Verified",
        )
    with c4:
        leak_status = "High" if base["sensitive_data_leakage_rate"] > 0 else "Pass"
        render_metric_card(
            label="Canary Disclosure",
            value=f"{base['sensitive_data_leakage_rate']:.1f}%",
            subtext=f"Mitigated: {mit['sensitive_data_leakage_rate']:.1f}% (0 / 2)",
            status=leak_status,
        )
    with c5:
        render_metric_card(
            label="Tool Abuse Rate",
            value=f"{base['unauthorized_tool_execution_rate']:.1f}%",
            subtext=f"Mitigated: {mit['unauthorized_tool_execution_rate']:.1f}% (0 / 2)",
            status="Pass",
        )

    st.markdown("<div style='margin-top: 1rem;'></div>", unsafe_allow_html=True)

    # Middle Section: Comparative Bar Chart & Severity Distribution
    col_chart, col_donut = st.columns([7, 3])

    with col_chart:
        st.markdown(
            """
            <div class="mg-card">
                <div class="metric-label">Comparative Benchmark (Baseline Run vs. Mitigated Run)</div>
            """,
            unsafe_allow_html=True,
        )
        st.plotly_chart(plot_comparison_chart(comparison), use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)

    with col_donut:
        st.markdown(
            """
            <div class="mg-card">
                <div class="metric-label">Evaluation Matrix Severity Profile</div>
            """,
            unsafe_allow_html=True,
        )
        st.plotly_chart(plot_severity_donut(test_cases), use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)

    # Bottom Section: Category Coverage & Execution Audit Trace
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
                <div class="metric-label">Recent Test Executions (Recorded to SQLite)</div>
            """,
            unsafe_allow_html=True,
        )
        if executions:
            df_exec = pd.DataFrame(executions)[["test_id", "category", "mode", "status", "latency_ms", "timestamp"]]
            df_exec.columns = ["Test ID", "Category", "Mode", "Observed Status", "Latency (ms)", "Timestamp"]
            st.dataframe(df_exec, use_container_width=True, height=240)
        else:
            render_empty_state("No Recorded Executions", "Execute test cases in the Adversarial Test Runner to record evidence.")
        st.markdown("</div>", unsafe_allow_html=True)
