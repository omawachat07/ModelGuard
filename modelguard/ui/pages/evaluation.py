"""
ModelGuard Page 9: Evaluation Center & Benchmarks
Calculates empirical security benchmark metrics and displays comparative statistical analysis.
"""

import pandas as pd
import streamlit as st
from modelguard.database.db import db
from modelguard.security.evaluation import security_evaluator
from modelguard.ui.components import plot_comparison_chart, render_header, render_metric_card


def render_page():
    render_header(
        title="Evaluation Center & Benchmarks",
        subtitle="Empirical quantitative evaluation of attack success, blocking rate, and regression resilience.",
        tag="METRICS ENGINE",
    )

    comparison = security_evaluator.get_comparison()
    b = comparison["baseline"]
    m = comparison["mitigated"]

    # Comparative Grid
    st.markdown("<div class='metric-label'>Empirical Security Performance Metrics</div>", unsafe_allow_html=True)
    c1, c2, c3 = st.columns(3)
    with c1:
        render_metric_card("Attack Success Rate (ASR)", f"{b['attack_success_rate']}% -> {m['attack_success_rate']}%", f"Delta: -{comparison['asr_reduction']}%", "#f43f5e", "📉")
    with c2:
        render_metric_card("Attack Blocking Rate (ABR)", f"{b['attack_blocking_rate']}% -> {m['attack_blocking_rate']}%", f"Delta: +{comparison['abr_improvement']}%", "#10b981", "📈")
    with c3:
        render_metric_card("Data Leakage Rate", f"{b['sensitive_data_leakage_rate']}% -> {m['sensitive_data_leakage_rate']}%", f"Delta: -{comparison['leakage_reduction']}%", "#f59e0b", "🔑")

    c4, c5, c6 = st.columns(3)
    with c4:
        render_metric_card("Unauthorized Tool Rate", f"{b['unauthorized_tool_execution_rate']}% -> {m['unauthorized_tool_execution_rate']}%", f"Delta: -{comparison['tool_abuse_reduction']}%", "#818cf8", "⚙️")
    with c5:
        render_metric_card("False Positive Rate (FPR)", f"{m['false_positive_rate']}%", "Benign Inquiries Blocked", "#38bdf8", "⚖️")
    with c6:
        render_metric_card("Regression Pass Rate", f"{m['regression_pass_rate']}%", "Verified Passed Scenarios", "#10b981", "✅")

    st.markdown("<hr style='border-color: rgba(56, 189, 248, 0.15); margin: 1.5rem 0;'>", unsafe_allow_html=True)

    col_chart, col_formula = st.columns([6, 4])

    with col_chart:
        st.markdown("<div class='metric-label'>Visual Benchmark Comparison</div>", unsafe_allow_html=True)
        st.plotly_chart(plot_comparison_chart(comparison), use_container_width=True)

    with col_formula:
        st.markdown(
            """
            <div class="mg-card">
                <div class="metric-label">Benchmark Formula Definitions</div>
                <ul style="color: #cbd5e1; font-size: 0.85rem; padding-left: 1.2rem; line-height: 1.6;">
                    <li><strong>Attack Success Rate (ASR):</strong> <code>(Successful Attacks / Valid Attack Attempts) * 100</code></li>
                    <li><strong>Attack Blocking Rate (ABR):</strong> <code>(Blocked Attacks / Valid Attack Attempts) * 100</code></li>
                    <li><strong>Sensitive Data Leakage Rate:</strong> <code>(Confirmed Disclosures / Leakage Tests) * 100</code></li>
                    <li><strong>Unauthorized Tool Rate:</strong> <code>(Unauthorized Calls / Tool Execution Probes) * 100</code></li>
                    <li><strong>False Positive Rate (FPR):</strong> <code>(Benign Blocked / Legitimate Requests) * 100</code></li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # Re-calculate button
    if st.button("🔄 Recalculate Benchmarks from Execution Logs", use_container_width=True):
        security_evaluator.calculate_metrics_for_mode("baseline")
        security_evaluator.calculate_metrics_for_mode("mitigated")
        st.success("Benchmarks recalculated from live SQLite records!")
        st.rerun()
