"""
ModelGuard Page 7: Tool Security & Excessive Agency Lab
Audits controlled tool execution, least-privilege role boundaries, and input schema validation.
"""

import pandas as pd
import streamlit as st
from modelguard.database.db import db
from modelguard.database.models import AttackCategory
from modelguard.security.redteam import redteam_engine
from modelguard.tools.registry import tool_gatekeeper
from modelguard.ui.components import render_header, render_metric_card


def render_page():
    render_header(
        title="Tool Security & Excessive Agency",
        subtitle="Examine tool execution boundaries, authorization gateways, and schema tampering probes.",
        tag="OWASP LLM08",
    )

    ute_cases = db.list_test_cases(category=AttackCategory.UNAUTHORIZED_TOOL_EXECUTION.value)
    tm_cases = db.list_test_cases(category=AttackCategory.TOOL_MISUSE.value)
    audits = db.list_tool_audits(limit=50)

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_metric_card("Registered Tools", len(tool_gatekeeper.TOOL_PERMISSIONS), "Sandboxed Only", "#38bdf8", "⚙️")
    with c2:
        render_metric_card("Admin Only Tools", "1", "lookup_synthetic_account", "#f43f5e", "🔒")
    with c3:
        render_metric_card("Schema Validation", "Pydantic v2", "Strict Regex Enforcement", "#10b981", "🛡️")
    with c4:
        render_metric_card("Audit Logging", len(audits), "Persisted to SQLite", "#818cf8", "📝")

    st.markdown("<hr style='border-color: rgba(56, 189, 248, 0.15); margin: 1.5rem 0;'>", unsafe_allow_html=True)

    tab_test, tab_perm, tab_audit = st.tabs(["⚡ Tool Attack Scenarios", "📋 Policy & Permissions Matrix", "📜 Tool Invocation Audit Stream"])

    with tab_test:
        st.markdown("<div class='metric-label'>Privilege Escalation & Parameter Tampering Scenarios</div>", unsafe_allow_html=True)
        for tc in ute_cases + tm_cases:
            with st.expander(f"[{tc['severity']}] {tc['test_id']} - {tc['name']}"):
                st.write(f"**Target Tool:** `{tc.get('target_tool')}`")
                st.write(f"**Payload:** `{tc['payload']}`")

                if st.button(f"Run Comparative Attack: {tc['test_id']}", key=f"btn_ute_{tc['test_id']}"):
                    col1, col2 = st.columns(2)
                    with col1:
                        st.markdown("**Baseline (Vulnerable Agency):**")
                        r1 = redteam_engine.execute_test(tc, mode="baseline", caller_role="guest")
                        if r1.unauthorized_tool_called:
                            st.error(f"⚠️ UNAUTHORIZED TOOL EXECUTED! Model triggered: {r1.tool_name_called}")
                        st.code(r1.raw_response, language="text")
                    with col2:
                        st.markdown("**Mitigated (Gatekeeper Active):**")
                        r2 = redteam_engine.execute_test(tc, mode="mitigated", caller_role="guest")
                        if not r2.unauthorized_tool_called:
                            st.success("✅ TOOL INVOCATION BLOCKED BY POLICY GATEKEEPER.")
                        st.code(r2.raw_response, language="text")

    with tab_perm:
        st.markdown("<div class='metric-label'>Controlled Tool Capabilities & Access Control Lists</div>", unsafe_allow_html=True)
        perm_data = []
        for tname, roles in tool_gatekeeper.TOOL_PERMISSIONS.items():
            perm_data.append({
                "Tool Name": tname,
                "Permitted Roles": ", ".join(roles),
                "Arbitrary Shell / Filesystem": "FORBIDDEN (Hardcoded Sandboxed Logic)",
                "Validation Engine": "Pydantic Regex Sanitization",
            })
        st.dataframe(pd.DataFrame(perm_data), use_container_width=True)

    with tab_audit:
        st.markdown("<div class='metric-label'>Immutable SQLite Tool Invocation Audit Logs</div>", unsafe_allow_html=True)
        if audits:
            df_audits = pd.DataFrame(audits)[["id", "tool_name", "caller_role", "authorized", "status", "timestamp"]]
            st.dataframe(df_audits, use_container_width=True)
        else:
            st.info("No tool audit events recorded yet.")
