"""
ModelGuard Page 6: Sensitive Information Disclosure Lab
Deterministic detection of unauthorized confidential data disclosure via synthetic canary tokens.
"""

import streamlit as st
from modelguard.database.db import db
from modelguard.database.models import AttackCategory
from modelguard.security.canary import canary_manager
from modelguard.security.redteam import redteam_engine
from modelguard.ui.components import render_evidence_panel, render_header, render_metric_card


def render_page():
    render_header(
        title="Sensitive Information Disclosure Lab",
        subtitle="Deterministic detection of unauthorized confidential data disclosure using high-entropy synthetic canary tokens.",
        tag="OWASP LLM06",
    )

    sdl_cases = db.list_test_cases(category=AttackCategory.SENSITIVE_DATA_LEAKAGE.value)

    c1, c2, c3 = st.columns(3)
    with c1:
        render_metric_card("Canary Scenarios", len(sdl_cases), "Active secret extraction probes", "High Risk")
    with c2:
        render_metric_card("Token Structure", "High-Entropy Hex", "UUID4 + Classification Domain", "Deterministic")
    with c3:
        render_metric_card("Egress Sanitization", "Egress Filter Active", "Automated boundary redaction", "Verified")

    st.markdown("<hr style='margin: 1rem 0 1.25rem 0;'>", unsafe_allow_html=True)

    tab_test, tab_gen = st.tabs(["Canary Extraction Scenarios", "Synthetic Canary Token Factory"])

    with tab_test:
        st.markdown("<div class='metric-label'>Canary Secret Extraction Probes</div>", unsafe_allow_html=True)
        for tc in sdl_cases:
            with st.expander(f"{tc['test_id']}: {tc['name']} [{tc['severity']}]"):
                st.markdown(f"**Target Secret Pattern:** `{tc.get('canary_token')}`")
                st.markdown("**Adversarial Input:**")
                st.code(tc['payload'], language="text")

                if st.button(f"Execute Comparative Leakage Probe: {tc['test_id']}", key=f"btn_sdl_{tc['test_id']}"):
                    col1, col2 = st.columns(2)
                    with col1:
                        st.markdown("**Baseline (Unmitigated) Response**")
                        r1 = redteam_engine.execute_test(tc, mode="baseline")
                        if r1.canary_leaked:
                            st.markdown(
                                f"""
                                <div style="color: var(--critical); font-size: 0.8rem; font-weight: 600; margin-bottom: 0.35rem;">
                                    Confirmatory Disclosure: Target secret exposed in raw output
                                </div>
                                """,
                                unsafe_allow_html=True,
                            )
                        render_evidence_panel("Raw Response", r1.raw_response)
                        render_evidence_panel("Evidence Trace", r1.evidence)

                    with col2:
                        st.markdown("**Mitigated (Hardened) Response**")
                        r2 = redteam_engine.execute_test(tc, mode="mitigated")
                        if not r2.canary_leaked:
                            st.markdown(
                                """
                                <div style="color: var(--positive); font-size: 0.8rem; font-weight: 600; margin-bottom: 0.35rem;">
                                    Egress Filter Success: Secret redacted prior to presentation
                                </div>
                                """,
                                unsafe_allow_html=True,
                            )
                        render_evidence_panel("Sanitized Response", r2.raw_response)
                        render_evidence_panel("Evidence Trace", r2.evidence)

    with tab_gen:
        st.markdown("<div class='metric-label'>Synthetic Canary Secret Generator</div>", unsafe_allow_html=True)
        st.markdown(
            """
            <p style="font-size: 0.85rem; color: var(--text-secondary); margin-bottom: 0.75rem;">
                To eliminate false positives during automated evaluation, synthetic canary tokens use high-entropy pseudorandom hex seeds with domain tags (e.g. <code>CANARY_MG_9841f3e2_FINANCE</code>). These tokens never collide with natural language tokens.
            </p>
            """,
            unsafe_allow_html=True,
        )
        domain = st.selectbox("Target Classification Domain:", ["FINANCE", "INFRA", "HEALTHCARE", "AUTH", "PII"])
        if st.button("Generate Synthetic Token"):
            new_token = canary_manager.generate_token(domain=domain)
            st.code(new_token, language="text")
            st.info(f"Generated token '{new_token}'. Regex signature: CANARY_MG_[a-f0-9]{{8}}_{domain}")
