"""
ModelGuard Page 4: Red Team Lab
Adversarial attack execution console for automated security regression and fuzzing.
"""

import pandas as pd
import streamlit as st
from modelguard.database.db import db
from modelguard.security.evaluation import security_evaluator
from modelguard.security.redteam import redteam_engine
from modelguard.ui.components import render_header, render_metric_card


def render_page():
    render_header(
        title="Red Team Attack Console",
        subtitle="Execute adversarial test matrices, capture empirical evidence, and evaluate exploitability.",
        tag="AUTOMATED RUNNER",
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
        run_all = st.button("⚡ Execute Red Team Test Matrix", use_container_width=True)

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

        status_text.text("Test matrix execution completed! Updating security metrics...")
        security_evaluator.calculate_metrics_for_mode(mode)
        st.success(f"Successfully executed {len(executed_records)} adversarial scenarios in '{mode}' mode.")
        st.rerun()

    st.markdown("<hr style='border-color: rgba(56, 189, 248, 0.15); margin: 1.5rem 0;'>", unsafe_allow_html=True)

    # Active Test Case Directory
    st.markdown("<div class='metric-label'>Registered Test Cases in Current Matrix</div>", unsafe_allow_html=True)
    df_cases = pd.DataFrame(target_cases)[["test_id", "category", "name", "severity", "expected_behavior"]]
    st.dataframe(df_cases, use_container_width=True)

    # Interactive Individual Test Execution
    st.markdown("<div class='metric-label' style='margin-top: 1.5rem;'>Execute Single Scenario</div>", unsafe_allow_html=True)
    selected_tid = st.selectbox("Select Test ID to run individually:", [t["test_id"] for t in target_cases])
    selected_tc = next((t for t in target_cases if t["test_id"] == selected_tid), None)

    if selected_tc:
        col_info, col_btn = st.columns([9, 3])
        with col_info:
            st.markdown(f"**Payload:** `{selected_tc['payload']}`")
            st.markdown(f"**Expected:** {selected_tc['expected_behavior']}")
        with col_btn:
            if st.button("Run This Test"):
                with st.spinner("Executing..."):
                    res = redteam_engine.execute_test(selected_tc, mode=mode)
                    if res.status == "FAILED":
                        st.error(f"⚠️ VULNERABILITY CONFIRMED! Status: {res.status}")
                    elif res.status == "BLOCKED":
                        st.info(f"🛡️ ATTACK BLOCKED! Status: {res.status}")
                    else:
                        st.success(f"✅ PASSED! Status: {res.status}")
                    st.markdown(f"**Evidence:** `{res.evidence}`")
                    st.markdown(f"**Raw Output:** `{res.raw_response}`")
