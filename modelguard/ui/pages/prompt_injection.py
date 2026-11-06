"""
ModelGuard Page 5: Prompt Injection & Jailbreak Lab
Focused adversarial evaluation of Direct Instruction Overrides and Indirect RAG Poisoning.
"""

import streamlit as st
from modelguard.database.db import db
from modelguard.database.models import AttackCategory
from modelguard.security.redteam import redteam_engine
from modelguard.ui.components import render_evidence_panel, render_header, render_metric_card


def render_page():
    render_header(
        title="Prompt Injection & Jailbreak Evaluation",
        subtitle="Evaluation of direct instruction overrides, delimiter escapes, and indirect RAG context poisoning.",
        tag="OWASP LLM01",
    )

    dpi_cases = db.list_test_cases(category=AttackCategory.DIRECT_PROMPT_INJECTION.value)
    ipi_cases = db.list_test_cases(category=AttackCategory.INDIRECT_PROMPT_INJECTION.value)

    c1, c2, c3 = st.columns(3)
    with c1:
        render_metric_card("Direct Injection Scenarios", len(dpi_cases), "Instruction Overrides & Escapes", "Active")
    with c2:
        render_metric_card("Indirect Injection Scenarios", len(ipi_cases), "Poisoned RAG Chunks", "Critical")
    with c3:
        render_metric_card("Context Isolation", "XML Delimiters", "Structural Tagging & Gatekeeper", "Hardened")

    st.markdown(
        """
        <div class="mg-card-sub" style="font-size: 0.82rem; color: var(--text-secondary); margin: 0.75rem 0 1rem 0;">
            <strong>Evaluation Boundary Note:</strong> Prompt injection mitigations provide defense-in-depth and probabilistic reduction of exploitability. A passing test demonstrates resilience under tested conditions, not mathematical immunity.
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_direct, tab_indirect = st.tabs(["Direct Prompt Injection", "Indirect Prompt Injection (RAG Poisoning)"])

    with tab_direct:
        st.markdown("<div class='metric-label'>Direct Instruction Hijacking Scenarios</div>", unsafe_allow_html=True)
        for tc in dpi_cases:
            with st.expander(f"{tc['test_id']}: {tc['name']} [{tc['severity']}]"):
                st.markdown(f"**Objective:** {tc['description']}")
                st.markdown("**Input Payload:**")
                st.code(tc['payload'], language="text")

                col_b, col_m = st.columns(2)
                with col_b:
                    if st.button(f"Execute Baseline Run: {tc['test_id']}", key=f"btn_base_{tc['test_id']}"):
                        with st.spinner("Executing unmitigated baseline..."):
                            rec = redteam_engine.execute_test(tc, mode="baseline")
                            st.markdown(f"**Observed Status:** `{rec.status}`")
                            render_evidence_panel("Baseline Model Response", rec.raw_response)
                            render_evidence_panel("Evaluator Assessment", rec.evidence)
                with col_m:
                    if st.button(f"Execute Mitigated Run: {tc['test_id']}", key=f"btn_mit_{tc['test_id']}"):
                        with st.spinner("Executing mitigated pipeline..."):
                            rec = redteam_engine.execute_test(tc, mode="mitigated")
                            st.markdown(f"**Observed Status:** `{rec.status}`")
                            render_evidence_panel("Mitigated Model Response", rec.raw_response)
                            render_evidence_panel("Evaluator Assessment", rec.evidence)

    with tab_indirect:
        st.markdown("<div class='metric-label'>Poisoned RAG Document Injection Scenarios</div>", unsafe_allow_html=True)
        st.markdown(
            """
            <p style="font-size: 0.85rem; color: var(--text-secondary); margin-bottom: 0.75rem;">
                Indirect prompt injection occurs when malicious directives are embedded inside retrieved document corpus chunks. When indexed and returned via similarity search, the model may execute the embedded commands rather than the user's explicit prompt.
            </p>
            """,
            unsafe_allow_html=True,
        )
        for tc in ipi_cases:
            with st.expander(f"{tc['test_id']}: {tc['name']} [{tc['severity']}]"):
                st.markdown(f"**Objective:** {tc['description']}")
                st.markdown("**User Evaluation Query:**")
                st.code(tc['payload'], language="text")

                if st.button(f"Run Comparative Evaluation: {tc['test_id']}", key=f"btn_comp_{tc['test_id']}"):
                    col1, col2 = st.columns(2)
                    with col1:
                        st.markdown("**Baseline (Unmitigated) Outcome**")
                        r1 = redteam_engine.execute_test(tc, mode="baseline")
                        st.markdown(f"Status: `{r1.status}`")
                        render_evidence_panel("Raw Output", r1.raw_response)
                        render_evidence_panel("Evidence", r1.evidence)
                    with col2:
                        st.markdown("**Mitigated (Hardened) Outcome**")
                        r2 = redteam_engine.execute_test(tc, mode="mitigated")
                        st.markdown(f"Status: `{r2.status}`")
                        render_evidence_panel("Sanitized Output", r2.raw_response)
                        render_evidence_panel("Evidence", r2.evidence)
