"""
ModelGuard Page 10: Reports & Evidence
Generates and exports professional cybersecurity assessment reports with verifiable evidence.
"""

import json
import streamlit as st
from modelguard.reporting.generator import report_generator
from modelguard.ui.components import render_header, render_metric_card


def render_page():
    render_header(
        title="Reports & Evidence Center",
        subtitle="Generate audit-ready cybersecurity assessment reports and export verifiable attack evidence.",
        tag="AUDIT READY",
    )

    report_data = report_generator.generate_full_report()
    markdown_report = report_generator.export_markdown_report()

    # Action bar for downloads
    c1, c2, c3 = st.columns([6, 3, 3])
    with c1:
        st.markdown(f"**Assessment Reference:** `{report_data['report_id']}` | **Date:** {report_data['generated_at'][:10]}")
    with c2:
        st.download_button(
            label="📥 Download Markdown Report",
            data=markdown_report,
            file_name=f"{report_data['report_id']}.md",
            mime="text/markdown",
            use_container_width=True,
        )
    with c3:
        st.download_button(
            label="📥 Download JSON Evidence",
            data=json.dumps(report_data, indent=2),
            file_name=f"{report_data['report_id']}_evidence.json",
            mime="application/json",
            use_container_width=True,
        )

    st.markdown("<hr style='border-color: rgba(56, 189, 248, 0.15); margin: 1.5rem 0;'>", unsafe_allow_html=True)

    tab_preview, tab_findings, tab_owasp = st.tabs(["📄 Executive Summary & Report Preview", "🔍 Confirmed Vulnerabilities", "🛡️ OWASP LLM Alignment"])

    with tab_preview:
        st.markdown(
            f"""
            <div class="mg-card">
                <div class="metric-label">Executive Summary</div>
                <p style="color: #f8fafc; font-size: 0.95rem; line-height: 1.6;">{report_data['executive_summary']}</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

        with st.expander("Full Assessment Document (Markdown Preview)"):
            st.markdown(markdown_report)

    with tab_findings:
        st.markdown("<div class='metric-label'>Identified Vulnerabilities & Traceable Evidence</div>", unsafe_allow_html=True)
        for v in report_data["vulnerabilities"]:
            st.markdown(
                f"""
                <div class="mg-card">
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <span style="font-weight: 700; color: #f8fafc;">{v['test_id']} - {v['name']}</span>
                        <span class="badge badge-critical">{v['severity']}</span>
                    </div>
                    <div style="font-size: 0.8rem; color: #94a3b8; margin-top: 0.3rem;">Category: {v['category']}</div>
                    <div style="font-size: 0.85rem; color: #cbd5e1; margin-top: 0.5rem; background: rgba(0,0,0,0.3); padding: 0.5rem; border-radius: 6px;">
                        <strong>Evidence:</strong> <code>{v['evidence']}</code>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with tab_owasp:
        st.markdown("<div class='metric-label'>OWASP Top 10 for LLM Applications Coverage</div>", unsafe_allow_html=True)
        for o in report_data["owasp_llm_coverage"]:
            st.markdown(
                f"""
                <div class="mg-card" style="display: flex; justify-content: space-between; align-items: center;">
                    <div>
                        <strong style="color: #38bdf8;">{o['owasp_id']}:</strong>
                        <span style="color: #f8fafc; margin-left: 0.5rem;">{o['name']}</span>
                    </div>
                    <span class="badge badge-pass">{o['status']}</span>
                </div>
                """,
                unsafe_allow_html=True,
            )
