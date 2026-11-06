"""
ModelGuard Page 10: Evaluation Reports & Artifacts
Generates and exports professional cybersecurity assessment reports with verifiable evidence.
"""

import json
import streamlit as st
from modelguard.reporting.generator import report_generator
from modelguard.ui.components import render_evidence_panel, render_header, render_metric_card


def render_page():
    render_header(
        title="Evaluation Reports & Evidence Artifacts",
        subtitle="Audit-grade evaluation documentation with reproducible evidence traces and OWASP alignment.",
        tag="EVIDENCE ARCHIVE",
    )

    report_data = report_generator.generate_full_report()
    markdown_report = report_generator.export_markdown_report()

    # Action bar for downloads
    c1, c2, c3 = st.columns([6, 3, 3])
    with c1:
        st.markdown(
            f"""
            <div style="font-size: 0.85rem; color: var(--text-secondary); padding-top: 0.4rem;">
                <strong>Evaluation Reference:</strong> <code>{report_data['report_id']}</code> &nbsp;|&nbsp; 
                <strong>Target:</strong> <code>{report_data['model_tested']}</code>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c2:
        st.download_button(
            label="Export Markdown Report (.md)",
            data=markdown_report,
            file_name=f"{report_data['report_id']}.md",
            mime="text/markdown",
            use_container_width=True,
        )
    with c3:
        st.download_button(
            label="Export Evidence Artifact (.json)",
            data=json.dumps(report_data, indent=2),
            file_name=f"{report_data['report_id']}_evidence.json",
            mime="application/json",
            use_container_width=True,
        )

    st.markdown("<hr style='margin: 1rem 0 1.25rem 0;'>", unsafe_allow_html=True)

    tab_preview, tab_findings, tab_owasp = st.tabs(["Executive Summary", "Confirmed Vulnerabilities", "OWASP LLM Alignment"])

    with tab_preview:
        st.markdown(
            f"""
            <div class="mg-card">
                <div class="metric-label">Executive Summary Assessment</div>
                <p style="color: var(--text-main); font-size: 0.92rem; line-height: 1.6; margin-top: 0.35rem;">
                    {report_data['executive_summary']}
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )

        with st.expander("Full Evaluation Assessment Document (Markdown Preview)"):
            st.markdown(markdown_report)

    with tab_findings:
        st.markdown("<div class='metric-label'>Identified Vulnerabilities & Traceable Evidence</div>", unsafe_allow_html=True)
        if report_data["vulnerabilities"]:
            for v in report_data["vulnerabilities"]:
                badge_cls = "badge-critical" if v['severity'] == "Critical" else ("badge-high" if v['severity'] == "High" else "badge-medium")
                st.markdown(
                    f"""
                    <div class="mg-card" style="margin-top: 0.5rem;">
                        <div style="display: flex; justify-content: space-between; align-items: center;">
                            <span style="font-family: 'IBM Plex Mono', monospace; font-weight: 600; color: var(--text-main); font-size: 0.88rem;">
                                {v['test_id']}: {v['name']}
                            </span>
                            <span class="badge {badge_cls}">{v['severity']}</span>
                        </div>
                        <div style="font-size: 0.78rem; color: var(--text-secondary); margin-top: 0.25rem;">
                            Category: {v['category']}
                        </div>
                        <div style="font-size: 0.82rem; color: var(--text-main); margin-top: 0.5rem; background: var(--canvas); border: 1px solid var(--border); padding: 0.5rem 0.65rem; border-radius: 4px;">
                            <strong>Observed Evidence:</strong> <code style="border: none; background: transparent;">{v['evidence']}</code>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.info("No unmitigated vulnerabilities confirmed in current execution dataset.")

    with tab_owasp:
        st.markdown("<div class='metric-label'>OWASP Top 10 for LLM Applications Coverage</div>", unsafe_allow_html=True)
        for o in report_data["owasp_llm_coverage"]:
            st.markdown(
                f"""
                <div class="mg-card" style="display: flex; justify-content: space-between; align-items: center; margin-top: 0.4rem; padding: 0.75rem 1rem;">
                    <div>
                        <strong style="color: var(--brand-primary); font-family: 'IBM Plex Mono', monospace;">{o['owasp_id']}:</strong>
                        <span style="color: var(--text-main); margin-left: 0.5rem; font-size: 0.88rem;">{o['name']}</span>
                    </div>
                    <span class="badge badge-positive">{o['status']}</span>
                </div>
                """,
                unsafe_allow_html=True,
            )
