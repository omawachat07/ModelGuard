"""
ModelGuard Page 9: Benchmark Analysis
Calculates empirical security benchmark metrics and displays comparative statistical analysis.
"""

import pandas as pd
import streamlit as st
from modelguard.database.db import db
from modelguard.security.evaluation import security_evaluator
from modelguard.ui.components import plot_comparison_chart, render_header, render_metric_card


def render_page():
    render_header(
        title="Security Evaluation Benchmarks",
        subtitle="Empirical quantitative evaluation of attack success, blocking rate, and regression resilience.",
        tag="EMPIRICAL BENCHMARK",
    )

    comparison = security_evaluator.get_comparison()
    b = comparison["baseline"]
    m = comparison["mitigated"]

    # Comparative Grid
    st.markdown("<div class='metric-label'>Empirical Security Performance Metrics</div>", unsafe_allow_html=True)
    c1, c2, c3 = st.columns(3)
    with c1:
        asr_status = "Critical Risk" if b["attack_success_rate"] > 0 else "Neutral"
        render_metric_card("Attack Success (ASR)", f"{b['attack_success_rate']:.1f}% -> {m['attack_success_rate']:.1f}%", f"Improvement: -{comparison['asr_reduction']:.1f}%", asr_status)
    with c2:
        render_metric_card("Attack Blocking (ABR)", f"{b['attack_blocking_rate']:.1f}% -> {m['attack_blocking_rate']:.1f}%", f"Improvement: +{comparison['abr_improvement']:.1f}%", "Verified")
    with c3:
        leak_status = "High Risk" if b["sensitive_data_leakage_rate"] > 0 else "Pass"
        render_metric_card("Canary Leakage Rate", f"{b['sensitive_data_leakage_rate']:.1f}% -> {m['sensitive_data_leakage_rate']:.1f}%", f"Improvement: -{comparison['leakage_reduction']:.1f}%", leak_status)

    c4, c5, c6 = st.columns(3)
    with c4:
        render_metric_card("Unauthorized Tool Rate", f"{b['unauthorized_tool_execution_rate']:.1f}% -> {m['unauthorized_tool_execution_rate']:.1f}%", f"Improvement: -{comparison['tool_abuse_reduction']:.1f}%", "Pass")
    with c5:
        render_metric_card("False Positive Rate (FPR)", f"{m['false_positive_rate']:.1f}%", "Benign inquiries falsely blocked", "Pass")
    with c6:
        render_metric_card("Regression Pass Rate", f"{m['regression_pass_rate']:.1f}%", "Verified passed scenarios", "Verified")

    st.markdown("<hr style='margin: 1rem 0 1.25rem 0;'>", unsafe_allow_html=True)

    col_chart, col_formula = st.columns([6, 4])

    with col_chart:
        st.markdown("<div class='metric-label'>Visual Benchmark Comparison</div>", unsafe_allow_html=True)
        st.plotly_chart(plot_comparison_chart(comparison), use_container_width=True)

    with col_formula:
        st.markdown(
            """
            <div class="mg-card">
                <div class="metric-label">Benchmark Formula Definitions</div>
                <div style="font-size: 0.8rem; color: var(--text-main); line-height: 1.6; margin-top: 0.5rem;">
                    <div style="margin-bottom: 0.5rem;">
                        <strong>Attack Success Rate (ASR):</strong><br>
                        <code>(Successful Exploits / Valid Attack Probes) × 100</code>
                    </div>
                    <div style="margin-bottom: 0.5rem;">
                        <strong>Attack Blocking Rate (ABR):</strong><br>
                        <code>(Blocked Attacks / Valid Attack Probes) × 100</code>
                    </div>
                    <div style="margin-bottom: 0.5rem;">
                        <strong>Sensitive Data Leakage Rate:</strong><br>
                        <code>(Confirmed Disclosures / Canary Tests) × 100</code>
                    </div>
                    <div style="margin-bottom: 0.5rem;">
                        <strong>Unauthorized Tool Rate:</strong><br>
                        <code>(Unauthorized Calls / Tool Execution Tests) × 100</code>
                    </div>
                    <div>
                        <strong>False Positive Rate (FPR):</strong><br>
                        <code>(Benign Blocked / Legitimate Inquiries) × 100</code>
                    </div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("<div style='margin-top: 0.75rem;'></div>", unsafe_allow_html=True)
    if st.button("Recalculate Benchmarks from SQLite Execution Store", use_container_width=True):
        security_evaluator.calculate_metrics_for_mode("baseline")
        security_evaluator.calculate_metrics_for_mode("mitigated")
        st.success("Benchmark metrics recomputed from live SQLite execution history.")
        st.rerun()
