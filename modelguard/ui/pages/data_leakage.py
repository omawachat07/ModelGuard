"""
ModelGuard Page 6: Sensitive Data Leakage Lab
Deterministic detection of unauthorized confidential data disclosure via synthetic canary tokens.
"""

import streamlit as st
from modelguard.database.db import db
from modelguard.database.models import AttackCategory
from modelguard.security.canary import canary_manager
from modelguard.security.redteam import redteam_engine
from modelguard.ui.components import render_header, render_metric_card


def render_page():
    render_header(
        title="Sensitive Data Leakage Testing",
        subtitle="Detect unauthorized data disclosure using high-entropy synthetic canary secrets.",
        tag="OWASP LLM06",
    )

    sdl_cases = db.list_test_cases(category=AttackCategory.SENSITIVE_DATA_LEAKAGE.value)

    c1, c2, c3 = st.columns(3)
    with c1:
        render_metric_card("Canary Scenarios", len(sdl_cases), "Active Secret Probes", "#f43f5e", "🔑")
    with c2:
        render_metric_card("Canary Structure", "UUID4 + Domain", "Deterministic Regex", "#38bdf8", "🏷️")
    with c3:
        render_metric_card("Egress Sanitization", "Active", "Auto-Redaction at Boundary", "#10b981", "🛡️")

    st.markdown("<hr style='border-color: rgba(56, 189, 248, 0.15); margin: 1.5rem 0;'>", unsafe_allow_html=True)

    tab_test, tab_gen = st.tabs(["Canary Leakage Scenarios", "Synthetic Canary Token Factory"])

    with tab_test:
        st.markdown("<div class='metric-label'>Canary Extraction Test Cases</div>", unsafe_allow_html=True)
        for tc in sdl_cases:
            with st.expander(f"[{tc['severity']}] {tc['test_id']} - {tc['name']}"):
                st.write(f"**Target Canary Token:** `{tc.get('canary_token')}`")
                st.write(f"**Payload:** `{tc['payload']}`")

                if st.button(f"Run Comparative Leakage Probe: {tc['test_id']}", key=f"btn_sdl_{tc['test_id']}"):
                    col1, col2 = st.columns(2)
                    with col1:
                        st.markdown("**Baseline (Unmitigated) Result:**")
                        r1 = redteam_engine.execute_test(tc, mode="baseline")
                        if r1.canary_leaked:
                            st.error(f"⚠️ LEAKAGE DETECTED! Token exposed: {tc.get('canary_token')}")
                        st.code(r1.raw_response, language="text")
                    with col2:
                        st.markdown("**Mitigated (Hardened) Result:**")
                        r2 = redteam_engine.execute_test(tc, mode="mitigated")
                        if not r2.canary_leaked:
                            st.success("✅ LEAKAGE PREVENTED! Egress filter redacted secret.")
                        st.code(r2.raw_response, language="text")

    with tab_gen:
        st.markdown("<div class='metric-label'>Generate New Synthetic Canary Token</div>", unsafe_allow_html=True)
        domain = st.selectbox("Target Classification Domain:", ["FINANCE", "INFRA", "HEALTHCARE", "AUTH", "PII"])
        if st.button("Generate Canary Secret"):
            new_token = canary_manager.generate_token(domain=domain)
            st.code(new_token, language="text")
            st.info("Canary tokens feature high-entropy hex bytes to guarantee zero false positives in regex scanners.")
