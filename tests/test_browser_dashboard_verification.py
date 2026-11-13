import asyncio
import os
from playwright.async_api import async_playwright

async def verify_all():
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        page = await browser.new_page(viewport={"width": 1440, "height": 900})
        
        console_errors = []
        page.on("console", lambda msg: console_errors.append(f"[{msg.type}] {msg.text}") if msg.type in ("error", "warning") else None)
        page_errors = []
        page.on("pageerror", lambda err: page_errors.append(str(err)))
        failed_requests = []
        page.on("requestfailed", lambda req: failed_requests.append(f"{req.method} {req.url}: {req.failure}"))
        
        print("1. Opening homepage http://127.0.0.1:8501 ...")
        resp = await page.goto("http://127.0.0.1:8501", wait_until="networkidle")
        assert resp.status == 200, f"Expected 200, got {resp.status}"
        
        print("2. Waiting for frontend initialization...")
        await page.wait_for_timeout(2000)
        
        print("3. Verifying Overview content is visible in viewport...")
        hero_visible = await page.is_visible(".hero-card")
        assert hero_visible, "Hero card is not visible!"
        
        kpi_count = await page.locator(".metric-card").count()
        assert kpi_count >= 5, f"Expected at least 5 KPI cards, found {kpi_count}"
        
        asr_text = await page.inner_text("#metricASR")
        print(f"   Metric Total Scenarios: {await page.inner_text('#metricTotalScenarios')}")
        print(f"   Metric Baseline ASR: {asr_text}")
        print(f"   Metric Hardened ABR: {await page.inner_text('#metricABR')}")
        
        # Check layout bounding rect
        layout = await page.evaluate("""() => {
            const ws = document.querySelector('.app-workspace').getBoundingClientRect();
            const ov = document.querySelector('#sec-overview').getBoundingClientRect();
            return {
                workspace: { top: ws.top, left: ws.left, width: ws.width, height: ws.height },
                overview: { top: ov.top, left: ov.left, width: ov.width, height: ov.height }
            };
        }""")
        print("   Layout geometry:", layout)
        assert layout["workspace"]["top"] == 0, f"Workspace top is {layout['workspace']['top']}, expected 0!"
        assert layout["workspace"]["left"] == 260, f"Workspace left is {layout['workspace']['left']}, expected 260!"
        
        print("4. Testing navigation through all 5 sections...")
        sections = [
            ("checks", "#navChecks", "#sec-checks", "Adversarial Security Checks"),
            ("playground", "#navPlayground", "#sec-playground", "Interactive AI Playground"),
            ("knowledge", "#navKnowledge", "#sec-knowledge", "Knowledge Base"),
            ("reports", "#navReports", "#sec-reports", "Security Evaluation Reports"),
            ("overview", "#navOverview", "#sec-overview", "Empirical Security Evaluation for LLM Applications")
        ]
        
        for name, nav_btn, sec_sel, expected_heading in sections:
            print(f"   -> Navigating to {name}...")
            await page.click(nav_btn)
            await page.wait_for_timeout(500)
            is_active = await page.evaluate(f"document.querySelector('{sec_sel}').classList.contains('active')")
            assert is_active, f"Section {sec_sel} is not active!"
            is_displayed = await page.evaluate(f"window.getComputedStyle(document.querySelector('{sec_sel}')).display !== 'none'")
            assert is_displayed, f"Section {sec_sel} display is none!"
            text = await page.inner_text(sec_sel)
            assert expected_heading in text, f"Expected heading '{expected_heading}' not in {name} text!"
            print(f"      OK: {name} is active, visible, and rendered content.")

        print("5. Testing page reload (refresh) persistence...")
        await page.reload(wait_until="networkidle")
        await page.wait_for_timeout(1500)
        hero_reloaded = await page.is_visible(".hero-card")
        assert hero_reloaded, "Hero card not visible after reload!"
        print("   OK: Page reloaded cleanly, Overview rendered without blank screen.")

        print("6. Checking console errors and failed network requests...")
        print(f"   Console warnings/errors: {len(console_errors)}")
        for c in console_errors:
            print(f"      {c}")
        print(f"   Page uncaught errors: {len(page_errors)}")
        for pe in page_errors:
            print(f"      {pe}")
        print(f"   Failed network requests: {len(failed_requests)}")
        for fr in failed_requests:
            print(f"      {fr}")
        assert len(page_errors) == 0, f"Page errors found: {page_errors}"
        assert len(failed_requests) == 0, f"Failed network requests: {failed_requests}"

        print("7. Capturing final screenshot...")
        os.makedirs("docs/screenshots", exist_ok=True)
        screenshot_path = "docs/screenshots/overview_dashboard_repaired.png"
        await page.screenshot(path=screenshot_path, full_page=False)
        print(f"   Screenshot saved to {screenshot_path}")

        await browser.close()
        print("\n=== ALL BROWSER CHECKS PASSED PERFECTLY ===")

def test_browser_dashboard_sections_and_layout():
    asyncio.run(verify_all())

if __name__ == "__main__":
    asyncio.run(verify_all())
