"""Real local browser tests. No injected dashboard or scan data."""
import json
import os
from pathlib import Path
import time
import httpx
import pytest
from playwright.sync_api import sync_playwright

pytestmark = pytest.mark.browser
BASE = "http://127.0.0.1:8765"
ARTIFACTS = Path(__file__).resolve().parents[2] / ".data" / "acceptance"

@pytest.fixture
def browser_page(request):
    if os.getenv("REPORISK_BROWSER_TESTS") != "1":
        pytest.skip("Set REPORISK_BROWSER_TESTS=1 with the real localhost application running")
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        # Reuse the installed Edge browser on Windows; downloading Chromium is optional.
        channel = os.getenv("REPORISK_BROWSER_CHANNEL", "msedge" if os.name == "nt" else "chromium")
        browser = p.chromium.launch(channel=channel if channel != "chromium" else None, headless=True)
        context = browser.new_context(viewport={"width": 1366, "height": 900}, record_video_dir=str(ARTIFACTS / "videos"), record_video_size={"width":1366,"height":768})
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        yield page, errors
        video = page.video
        context.close()
        if video:
            video.save_as(str(ARTIFACTS / f"{request.node.name}.webm"))
        browser.close()

def test_dashboard_responsive_and_keyboard(browser_page):
    page, errors = browser_page
    page.goto(BASE)
    page.get_by_role("heading", name="Dependency investigation.").wait_for()
    assert page.get_by_label("Public GitHub repository").is_visible()
    page.keyboard.press("Tab")
    assert page.get_by_role("link", name="Skip to content").evaluate("e => e === document.activeElement")
    for width in [360, 768, 1366]:
        page.set_viewport_size({"width": width, "height": 900})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        page.screenshot(path=str(ARTIFACTS / f"dashboard-{width}.png"), full_page=True)
    assert not errors

def test_saved_real_report_and_on_demand_brief(browser_page):
    page, errors = browser_page
    summaries = page.request.get(BASE + "/api/scans").json()
    summary = next((r for r in summaries if r.get("package_count",0) > 0 and r["status"] in {"completed","completed_with_warnings"} and r["provider"] == "ollama"), None)
    if not summary:
        pytest.skip("Run a genuine local scan before checking saved evidence and on-demand generation")
    scan_id = summary["id"]
    report = page.request.get(f"{BASE}/api/scans/{scan_id}").json()
    page.goto(f"{BASE}/scans/{scan_id}")
    page.locator("#finding-rows tr").first.wait_for()
    package = report["findings"][0]["package"]
    page.get_by_label("Search findings").fill(package)
    assert page.locator("#finding-rows tr").count() > 0
    page.get_by_label("Search findings").fill("")
    target = next((f for f in report["findings"] if f["brief_status"] == "pending"), None)
    if target:
        page.goto(f"{BASE}/scans/{scan_id}/findings/{target['id']}")
        page.get_by_role("button",name="Generate brief",exact=True).click()
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            report = page.request.get(f"{BASE}/api/scans/{scan_id}").json()
            target = next(f for f in report["findings"] if f["id"] == target["id"])
            if target["brief_status"] in {"ready","unavailable"}: break
            time.sleep(2)
        assert target["brief_status"] == "ready", target.get("brief_error")
        page.reload()
        page.locator("#brief-content .badge").filter(has_text="ready").wait_for()
        page.screenshot(path=str(ARTIFACTS / "on-demand-finding.png"), full_page=True)
    page.goto(f"{BASE}/scans/{scan_id}")
    page.locator("#finding-rows tr").first.wait_for()
    page.screenshot(path=str(ARTIFACTS / "final-real-scan.png"), full_page=True)
    for format, suffix in [("json","json"),("html","html"),("markdown","md")]:
        response = page.request.get(f"{BASE}/api/scans/{scan_id}/report?format={format}")
        assert response.ok
        (ARTIFACTS / f"reporisk-final-report.{suffix}").write_bytes(response.body())
    assert not errors

def test_real_browser_scan_and_exports(browser_page):
    if os.getenv("REPORISK_LIVE_TESTS") != "1":
        pytest.skip("Set REPORISK_LIVE_TESTS=1 to run real external integrations")
    page, errors = browser_page
    page.goto(BASE)
    page.get_by_label("Public GitHub repository").fill("https://github.com/langflow-ai/langflow")
    page.wait_for_function("!document.getElementById('provider-info').textContent.includes('Checking')", timeout=10000)
    provider = os.getenv("REPORISK_LIVE_PROVIDER", "hosted")
    page.get_by_label("AI provider").select_option(provider)
    page.get_by_role("button", name="Run investigation", exact=True).click()
    page.wait_for_url("**/scans/*", timeout=15000)
    scan_id = page.url.rsplit("/", 1)[-1]
    deadline, last = time.monotonic() + 1200, ""
    report = None
    while time.monotonic() < deadline:
        response = page.request.get(f"{BASE}/api/scans/{scan_id}")
        report = response.json()
        if report["status"] != last:
            last = report["status"]
            print(f"Actual scan {scan_id}: {last}", flush=True)
        if last in {"completed", "completed_with_warnings", "failed", "cancelled", "interrupted"}:
            break
        time.sleep(2)
    assert report["status"] in {"completed", "completed_with_warnings"}, report.get("error")
    assert report["package_count"] > 0
    assert {Path(f["path"]).name for f in report["files"]} >= {"uv.lock", "package-lock.json"}
    assert len(report["commit"]) == 40
    page.reload()
    page.locator("#finding-rows tr").first.wait_for(timeout=10000)
    page.screenshot(path=str(ARTIFACTS / "real-scan.png"), full_page=True)
    for format, suffix in [("json", "json"), ("html", "html"), ("markdown", "md")]:
        response = page.request.get(f"{BASE}/api/scans/{scan_id}/report?format={format}")
        assert response.ok
        (ARTIFACTS / f"reporisk-real-report.{suffix}").write_bytes(response.body())
    first = report["findings"][0]
    page.goto(f"{BASE}/scans/{scan_id}/findings/{first['id']}")
    page.get_by_role("heading", name="AI investigation brief").wait_for()
    page.screenshot(path=str(ARTIFACTS / "real-finding.png"), full_page=True)
    for width in [360, 768, 1366]:
        page.set_viewport_size({"width": width, "height": 900})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    (ARTIFACTS / "browser-live-summary.json").write_text(json.dumps({"scan_id": scan_id, "commit": report["commit"], "package_count": report["package_count"], "findings": len(report["findings"]), "ready_briefs": sum(f["brief_status"] == "ready" for f in report["findings"]), "brief_errors": [f["brief_error"] for f in report["findings"] if f.get("brief_error")]}, indent=2), encoding="utf-8")
    assert any(f["brief_status"] == "ready" for f in report["findings"]), f"Real scanner succeeded, but {provider} AI did not generate a validated brief"
    assert not errors

