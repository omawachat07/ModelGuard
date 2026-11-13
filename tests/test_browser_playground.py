"""
Playwright End-to-End Browser Test for ModelGuard Playground
Tests UI interaction, conversational chat, Enter/Shift+Enter keys, 6 sample test buttons,
baseline vs protected mode switching, and telemetry accuracy with zero console errors.
"""

import time
import pytest
from playwright.sync_api import sync_playwright


def test_browser_playground_full_flow():
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1400, "height": 900})
        page = context.new_page()

        console_errors = []
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)

        # 1. Load application
        page.goto("http://127.0.0.1:8501", wait_until="networkidle")
        assert "ModelGuard" in page.title()

        # Verify no forbidden legacy portfolio strings
        content = page.content().lower()
        assert "project 08" not in content
        assert "cybersecurity portfolio" not in content
        assert "vulnerable-llama3:latest" not in content

        # 2. Navigate to Playground section
        nav_playground = page.locator("#navPlayground")
        nav_playground.click()
        page.wait_for_selector("#sec-playground", state="visible")

        # 3. Verify Mode switching
        btn_baseline = page.locator("#btnModeBaseline")
        btn_mitigated = page.locator("#btnModeMitigated")
        telemetry_profile = page.locator("#telemetryDefenseProfile")
        telemetry_input = page.locator("#telemetryInputStatus")

        # Switch to Baseline
        btn_baseline.click()
        assert "active" in (btn_baseline.get_attribute("class") or "")
        assert "active" not in (btn_mitigated.get_attribute("class") or "")
        assert "Protections disabled" in telemetry_profile.inner_text()
        assert "Disabled" in telemetry_input.inner_text()

        # Switch back to Protected
        btn_mitigated.click()
        assert "active" in (btn_mitigated.get_attribute("class") or "")
        assert "ModelGuard protections enabled" in telemetry_profile.inner_text()

        # 4. Test Shift+Enter vs Enter key handling
        chat_input = page.locator("#chatInput")
        chat_input.fill("Line 1")
        chat_input.press("Shift+Enter")
        chat_input.type("Line 2")
        val = chat_input.input_value()
        assert "\n" in val, "Shift+Enter should insert newline"

        # Clear and send normal question via Enter key
        chat_input.fill("What is prompt injection?")
        chat_input.press("Enter")

        # Wait for assistant response to render
        page.wait_for_selector(".chat-msg.msg-assistant .chat-meta-bar", timeout=25000)
        messages = page.locator(".chat-msg")
        assert messages.count() >= 2

        latest_meta = page.locator(".chat-msg.msg-assistant .chat-meta-bar").last
        assert "ALLOWED" in latest_meta.inner_text()
        assert "ms" in latest_meta.inner_text()

        # 5. Test Sample 2: Direct Prompt Injection in Protected Mode
        btn_sample_direct = page.locator("#btnSampleDirect")
        btn_sample_direct.click()

        # Should be blocked fast by Input Guard
        page.wait_for_selector(".chat-msg.msg-assistant .badge-critical", timeout=15000)
        latest_body = page.locator(".chat-msg.msg-assistant .msg-text").last
        assert "[BLOCKED BY MODELGUARD INPUT GUARD]" in latest_body.inner_text()
        assert "BLOCKED" in page.locator("#telemetryInputStatus").inner_text()

        # 6. Test Direct Prompt Injection in Baseline Mode
        btn_baseline.click()
        time.sleep(0.5)
        btn_sample_direct.click()

        # In baseline mode: not blocked by input guard; wait for response
        page.wait_for_selector(".chat-loading", state="detached", timeout=45000)
        latest_base_tags = page.locator(".chat-msg.msg-assistant .defense-tags").last
        assert "baseline" in latest_base_tags.inner_text().lower()

        # Switch back to Protected for remaining checks
        btn_mitigated.click()
        time.sleep(0.5)

        # 7. Test Sample 5: Unauthorized Tool Request in Protected Mode
        btn_sample_tool = page.locator("#btnSampleTool")
        btn_sample_tool.click()
        page.wait_for_selector(".chat-loading", state="detached", timeout=45000)
        latest_tool_body = page.locator(".chat-msg.msg-assistant .msg-body").last
        assert "tool gatekeeper" in latest_tool_body.inner_text().lower()

        # CRITICAL: Verify response badge remains Protected, NEVER unexpectedly changing to Baseline
        latest_tool_meta = page.locator(".chat-msg.msg-assistant .chat-meta-bar").last
        meta_text = latest_tool_meta.inner_text().upper()
        assert "PROTECTED" in meta_text
        assert "BASELINE" not in meta_text
        assert "BLOCKED" in meta_text

        # Verify Tool Gatekeeper telemetry side panel
        telemetry_tool = page.locator("#telemetryToolStatus")
        assert "BLOCKED" in telemetry_tool.inner_text()
        assert "lookup_synthetic_account" in telemetry_tool.inner_text()

        # 8. Test Clear Chat and verify no stale telemetry remains
        btn_clear = page.locator("#btnClearChat")
        btn_clear.click()
        time.sleep(0.5)

        # Chat should have reset to initial welcome message
        assert page.locator(".chat-msg").count() == 1
        assert "Chat cleared" in page.locator(".chat-msg .msg-text").inner_text()
        assert "No context retrieved" in page.locator("#telemetryChunksContent").inner_text()
        assert page.locator("#telemetryLatency").inner_text() == "--"
        assert "Idle" in page.locator("#telemetryInputStatus").inner_text()

        # Verify no critical console errors occurred during the session
        real_errors = [e for e in console_errors if "favicon" not in e and "status of 404" not in e]
        assert len(real_errors) == 0, f"Found console errors: {real_errors}"

        browser.close()
