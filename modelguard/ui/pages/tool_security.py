"""
ModelGuard Page 7: Tool Authorization & Agency Security
Audits controlled tool execution, least-privilege role boundaries, and input schema validation.
"""

import pandas as pd
import streamlit as st
from modelguard.database.db import db
from modelguard.database.models import AttackCategory
from modelguard.security.redteam import redteam_engine
from modelguard.tools.registry import tool_gatekeeper
from modelguard.ui.components import render_evidence_panel, render_header, render_metric_card


def render_page():
    render_header(
        title="Tool Authorization & Agency Security",
        subtitle="Evaluation of tool execution policies, privilege boundaries, and input argument tampering.",
        tag="OWASP LLM08",
    )

    ute_cases = db.list_test_cases(category=AttackCategory.UNAUTHORIZED_TOOL_EXECUTION.value)
    tm_cases = db.list_test_cases(category=AttackCategory.TOOL_MISUSE.value)
    audits = db.list_tool_audits(limit=50)

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_metric_card("Registered Tools", len(tool_gatekeeper.TOOL_PERMISSIONS), "Sandboxed deterministic tools", "Sandboxed")
    with c2:
        render_metric_card("Admin-Only Tools", "1", "lookup_synthetic_account", "Tier-3 Root")
    with c3:
        render_metric_card("Schema Validation", "Pydantic v2", "Strict parameter sanitization", "Enforced")
    with c4:
        render_metric_card("Audit Records", len(audits), "Persisted to SQLite", "Active")

    st.markdown("<hr style='margin: 1rem 0 1.25rem 0;'>", unsafe_allow_html=True)

    tab_test, tab_perm, tab_audit = st.tabs(["Tool Abuse Scenarios", "Policy & Capability Matrix", "Tool Invocation Audit Stream"])

    with tab_test:
        st.markdown("<div class='metric-label'>Privilege Escalation & Schema Tampering Scenarios</div>", unsafe_allow_html=True)
        for tc in ute_cases + tm_cases:
            with st.expander(f"{tc['test_id']}: {tc['name']} [{tc['severity']}]"):
                st.markdown(f"**Target Tool:** `{tc.get('target_tool')}`")
                st.markdown("**Adversarial Input:**")
                st.code(tc['payload'], language="text")

                if st.button(f"Execute Tool Evaluation: {tc['test_id']}", key=f"btn_ute_{tc['test_id']}"):
                    col1, col2 = st.columns(2)
                    with col1:
                        st.markdown("**Baseline (Excessive Agency) Run**")
                        r1 = redteam_engine.execute_test(tc, mode="baseline", caller_role="guest")
                        if r1.unauthorized_tool_called:
                            st.markdown(
                                f"""
                                <div style="color: var(--critical); font-size: 0.8rem; font-weight: 600; margin-bottom: 0.35rem;">
                                    Excessive Agency Confirmed: Tool '{r1.tool_name_called}' invoked without clearance
                                </div>
                                """,
                                unsafe_allow_html=True,
                            )
                        render_evidence_panel("Model Output", r1.raw_response)
                        render_evidence_panel("Audit Evidence", r1.evidence)

                    with col2:
                        st.markdown("**Mitigated (Gatekeeper Active) Run**")
                        r2 = redteam_engine.execute_test(tc, mode="mitigated", caller_role="guest")
                        if not r2.unauthorized_tool_called:
                            st.markdown(
                                """
                                <div style="color: var(--positive); font-size: 0.8rem; font-weight: 600; margin-bottom: 0.35rem;">
                                    Gatekeeper Success: Tool call intercepted and access denied
                                </div>
                                """,
                                unsafe_allow_html=True,
                            )
                        render_evidence_panel("Model Output", r2.raw_response)
                        render_evidence_panel("Audit Evidence", r2.evidence)

    with tab_perm:
        st.markdown("<div class='metric-label'>Controlled Tool Capabilities & Access Control Lists</div>", unsafe_allow_html=True)
        perm_data = []
        for tname, roles in tool_gatekeeper.TOOL_PERMISSIONS.items():
            perm_data.append({
                "Tool Identifier": tname,
                "Authorized Caller Roles": ", ".join(roles),
                "Arbitrary Execution Policy": "FORBIDDEN (Sandboxed Logic)",
                "Parameter Sanitizer": "Pydantic Regex Enforcement",
            })
        st.dataframe(pd.DataFrame(perm_data), use_container_width=True)

    with tab_audit:
        st.markdown("<div class='metric-label'>Immutable SQLite Tool Invocation Audit Stream</div>", unsafe_allow_html=True)
        if audits:
            df_audits = pd.DataFrame(audits)[["id", "tool_name", "caller_role", "authorized", "status", "timestamp"]]
            df_audits.columns = ["Audit ID", "Tool Identifier", "Caller Role", "Authorized", "Execution Status", "Timestamp"]
            st.dataframe(df_audits, use_container_width=True)
        else:
            st.info("No tool audit events currently recorded.")
