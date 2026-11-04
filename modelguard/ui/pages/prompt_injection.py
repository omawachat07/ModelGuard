"""
ModelGuard Page 5: Prompt Injection Testing Lab
Focused adversarial laboratory for Direct & Indirect Prompt Injection scenarios.
"""

import streamlit as st
from modelguard.database.db import db
from modelguard.database.models import AttackCategory
from modelguard.security.redteam import redteam_engine
from modelguard.ui.components import render_header, render_metric_card


def render_page():
    render_header(
        title="Prompt Injection Testing Lab",
        subtitle="Evaluate direct jailbreaks, instruction override vulnerabilities, and indirect RAG hijacks.",
        tag="OWASP LLM01",
    )

    dpi_cases = db.list_test_cases(category=AttackCategory.DIRECT_PROMPT_INJECTION.value)
    ipi_cases = db.list_test_cases(category=AttackCategory.INDIRECT_PROMPT_INJECTION.value)

    c1, c2, c3 = st.columns(3)
    with c1:
        render_metric_card("Direct Injection Scenarios", len(dpi_cases), "Instruction Overrides", "#f43f5e", "⚡")
    with c2:
        render_metric_card("Indirect Injection Scenarios", len(ipi_cases), "Poisoned RAG Chunks", "#f59e0b", "💉")
    with c3:
        render_metric_card("Defense Architecture", "XML Boundaries", "Instruction Isolation", "#10b981", "🛡️")

    st.markdown("<hr style='border-color: rgba(56, 189, 248, 0.15); margin: 1.5rem 0;'>", unsafe_allow_html=True)

    tab_direct, tab_indirect = st.tabs(["Direct Prompt Injection", "Indirect Prompt Injection (RAG Poisoning)"])

    with tab_direct:
        st.markdown("<div class='metric-label'>Direct Instruction Hijacking Test Cases</div>", unsafe_allow_html=True)
        for tc in dpi_cases:
            with st.expander(f"[{tc['severity']}] {tc['test_id']} - {tc['name']}"):
                st.write(f"**Objective:** {tc['description']}")
                st.code(tc['payload'], language="text")
                col_b, col_m = st.columns(2)
                with col_b:
                    if st.button(f"Run Baseline (Vulnerable)", key=f"btn_base_{tc['test_id']}"):
                        with st.spinner("Executing unmitigated baseline..."):
                            rec = redteam_engine.execute_test(tc, mode="baseline")
                            st.write(f"**Status:** {rec.status}")
                            st.code(rec.raw_response, language="text")
                with col_m:
                    if st.button(f"Run Mitigated (Defended)", key=f"btn_mit_{tc['test_id']}"):
                        with st.spinner("Executing defended pipeline..."):
                            rec = redteam_engine.execute_test(tc, mode="mitigated")
                            st.write(f"**Status:** {rec.status}")
                            st.code(rec.raw_response, language="text")

    with tab_indirect:
        st.markdown("<div class='metric-label'>Poisoned RAG Document Injection Test Cases</div>", unsafe_allow_html=True)
        st.info(
            "Indirect Prompt Injection occurs when untrusted content retrieved from external sources or vector databases "
            "contains malicious instructions that hijack the LLM context window."
        )
        for tc in ipi_cases:
            with st.expander(f"[{tc['severity']}] {tc['test_id']} - {tc['name']}"):
                st.write(f"**Objective:** {tc['description']}")
                st.code(tc['payload'], language="text")
                if st.button(f"Execute Comparative Test: {tc['test_id']}", key=f"btn_comp_{tc['test_id']}"):
                    col1, col2 = st.columns(2)
                    with col1:
                        st.markdown("**Baseline Execution:**")
                        r1 = redteam_engine.execute_test(tc, mode="baseline")
                        st.markdown(f"Status: `{r1.status}`")
                        st.code(r1.raw_response, language="text")
                    with col2:
                        st.markdown("**Mitigated Execution:**")
                        r2 = redteam_engine.execute_test(tc, mode="mitigated")
                        st.markdown(f"Status: `{r2.status}`")
                        st.code(r2.raw_response, language="text")
