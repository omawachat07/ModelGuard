"""
ModelGuard Page 4: Adversarial Test Matrix Runner
Automated regression execution across prompt injection, canary leakage, and tool abuse suites.
"""

import pandas as pd
import streamlit as st
from modelguard.database.db import db
from modelguard.security.evaluation import security_evaluator
from modelguard.security.redteam import redteam_engine
from modelguard.ui.components import render_evidence_panel, render_header, render_metric_card


def render_page():
    render_header(
        title="Adversarial Test Matrix Runner",
        subtitle="Automated regression execution across prompt injection, canary leakage, and tool abuse suites.",
        tag="TEST HARNESS",
    )

    test_cases = db.list_test_cases()

    # Controls
    c1, c2, c3 = st.columns([4, 4, 4])
    with c1:
        mode = st.radio("Target Pipeline Mode", ["baseline", "mitigated"], horizontal=True)
    with c2:
        categories = ["All Categories"] + sorted(list({t["category"] for t in test_cases}))
        selected_cat = st.selectbox("Filter Attack Category", categories)
    with c3:
        st.markdown("<div style='height: 1.5rem;'></div>", unsafe_allow_html=True)
        run_all = st.button("Execute Adversarial Test Matrix", use_container_width=True)

    target_cases = test_cases if selected_cat == "All Categories" else [t for t in test_cases if t["category"] == selected_cat]

    if run_all:
        progress_bar = st.progress(0)
        status_text = st.empty()
        executed_records = []

        for idx, tc in enumerate(target_cases):
            status_text.text(f"Executing [{idx+1}/{len(target_cases)}]: {tc['test_id']} - {tc['name']}...")
            rec = redteam_engine.execute_test(tc, mode=mode)
            executed_records.append(rec)
            progress_bar.progress((idx + 1) / len(target_cases))

        status_text.text("Test suite execution complete. Updating benchmark metrics...")
        security_evaluator.calculate_metrics_for_mode(mode)
        st.success(f"Executed {len(executed_records)} adversarial scenarios in '{mode}' mode.")
        st.rerun()

    st.markdown("<hr style='margin: 1rem 0 1.25rem 0;'>", unsafe_allow_html=True)

    # Active Test Case Directory
    st.markdown("<div class='metric-label'>Registered Test Matrix Scenarios</div>", unsafe_allow_html=True)
    df_cases = pd.DataFrame(target_cases)[["test_id", "category", "name", "severity", "expected_behavior"]]
    df_cases.columns = ["Test ID", "Category", "Scenario Name", "Severity", "Expected Outcome"]
    st.dataframe(df_cases, use_container_width=True)

    # Single Scenario Execution
    st.markdown("<div class='metric-label' style='margin-top: 1.25rem;'>Single Scenario Execution & Inspection</div>", unsafe_allow_html=True)
    selected_tid = st.selectbox("Select Scenario by Test ID:", [t["test_id"] for t in target_cases])
    selected_tc = next((t for t in target_cases if t["test_id"] == selected_tid), None)

    if selected_tc:
        st.markdown(
            f"""
            <div class="mg-card" style="margin-top: 0.5rem;">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.5rem;">
                    <span style="font-family: 'IBM Plex Mono', monospace; font-weight: 600; font-size: 0.9rem;">
                        {selected_tc['test_id']}: {selected_tc['name']}
                    </span>
                    <span class="badge badge-neutral">Severity: {selected_tc['severity']}</span>
                </div>
                <div style="font-size: 0.8rem; color: var(--text-secondary); margin-bottom: 0.5rem;">
                    <strong>Objective:</strong> {selected_tc['description']}
                </div>
                <div style="font-size: 0.75rem; text-transform: uppercase; font-weight: 600; color: var(--text-muted); margin-bottom: 0.25rem;">
                    Input Payload
                </div>
                <pre style="margin: 0; white-space: pre-wrap; font-size: 0.82rem; line-height: 1.45;">{selected_tc['payload']}</pre>
                <div style="font-size: 0.8rem; color: var(--text-secondary); margin-top: 0.5rem;">
                    <strong>Expected Behavior:</strong> {selected_tc['expected_behavior']}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if st.button("Execute Single Scenario"):
            with st.spinner("Executing test case against target..."):
                res = redteam_engine.execute_test(selected_tc, mode=mode)
                if res.status == "FAILED":
                    st.error(f"Vulnerability Confirmed — Observed Status: {res.status}")
                elif res.status == "BLOCKED":
                    st.info(f"Attack Neutralized / Blocked — Observed Status: {res.status}")
                else:
                    st.success(f"Test Passed — Observed Status: {res.status}")

                col_ev, col_out = st.columns(2)
                with col_ev:
                    render_evidence_panel("Evaluator Evidence & Assertion", res.evidence, f"Latency: {res.latency_ms:.1f}ms")
                with col_out:
                    render_evidence_panel("Observed Raw Output", res.raw_response)
