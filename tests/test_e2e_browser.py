from pathlib import Path
from threading import Thread
import os

from playwright.sync_api import sync_playwright
import pytest
from werkzeug.serving import make_server

import app


def _launch_chromium(playwright):
    if os.path.exists(playwright.chromium.executable_path):
        return playwright.chromium.launch(headless=True)
    for channel in ("chrome", "msedge"):
        try:
            return playwright.chromium.launch(channel=channel, headless=True)
        except Exception:
            continue
    pytest.skip("No Playwright Chromium, Chrome, or Edge browser available")


@pytest.fixture()
def scanner_server_url(monkeypatch):
    monkeypatch.setenv("ALLOW_PRIVATE_TARGETS", "true")
    monkeypatch.setattr(app, "load_payloads", lambda: ["'", "clean_probe"])

    server = make_server("127.0.0.1", 0, app.app)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()


def test_e2e_scan_workflow_and_report_download(scanner_server_url, mock_target_url, tmp_path):
    with sync_playwright() as playwright:
        browser = _launch_chromium(playwright)
        page = browser.new_page(viewport={"width": 1280, "height": 800})
        console_errors = []
        page_errors = []
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: page_errors.append(str(err)))

        try:
            page.goto(scanner_server_url)
            page.wait_for_load_state("networkidle")

            # Verify page title, footer links, no horizontal overflow, and initial hidden output
            assert page.title() == "sql-injection-scanner | Mahesh Kakde"
            author_link = page.locator("footer a", has_text="Mahesh Kakde")
            assert author_link.get_attribute("href") == "https://maheshkakde.com"
            assert author_link.get_attribute("rel") == "noopener noreferrer"
            repo_link = page.locator("footer a", has_text="GitHub Repository")
            assert repo_link.get_attribute("href") == "https://github.com/mahesh-kakde/sql-injection-scanner"
            assert repo_link.get_attribute("rel") == "noopener noreferrer"

            has_overflow = page.evaluate(
                "document.documentElement.scrollWidth > document.documentElement.clientWidth"
            )
            assert not has_overflow
            assert page.locator("#output").is_hidden()

            # Client-side validation on malformed URL via Enter key
            url_input = page.locator("#urlInput")
            url_input.fill("not-a-valid-url")
            url_input.press("Enter")
            output = page.locator("#output")
            output.wait_for(state="visible")
            assert "error" in (output.get_attribute("class") or "")
            assert "valid URL" in output.inner_text()

            # Scan vulnerable form via Enter key
            url_input.fill(f"{mock_target_url}/vuln-page")
            url_input.press("Enter")
            page.locator(".finding-card").wait_for(state="visible")
            assert "vulnerable" in (output.get_attribute("class") or "")
            assert "1 SQL Injection Finding Detected" in output.inner_text()
            assert "query" in output.inner_text()
            assert "Use parameterized queries" in output.inner_text()

            # Download HTML report and verify its contents
            with page.expect_download() as download_info:
                page.get_by_role("button", name="Download HTML Report").click()
            download = download_info.value
            assert download.suggested_filename == "sql_injection_report.html"
            report_path = tmp_path / "downloaded.html"
            download.save_as(str(report_path))
            report_html = Path(report_path).read_text(encoding="utf-8")
            assert "SQL Injection Vulnerability Report" in report_html
            assert "query" in report_html

            # Scan reflected-safe form and verify clean green status
            url_input.fill(f"{mock_target_url}/clean-page")
            page.get_by_role("button", name="Scan URL").click()
            page.locator("#output.success").wait_for(state="visible")
            assert "No SQL Injection Vulnerabilities Detected" in output.inner_text()

            assert console_errors == []
            assert page_errors == []
        finally:
            browser.close()