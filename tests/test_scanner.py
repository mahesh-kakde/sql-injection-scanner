from unittest.mock import MagicMock, patch

import pytest
import requests

import app


@pytest.fixture()
def client():
    return app.app.test_client()


def test_validate_target_url_blocks_unsafe_and_private_targets(monkeypatch):
    monkeypatch.delenv("ALLOW_PRIVATE_TARGETS", raising=False)

    invalid_urls = [
        "",
        "   ",
        "file:///etc/passwd",
        "ftp://example.com",
        "http://user:pass@example.com",
        "http://127.0.0.1:5000",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/admin",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://100.64.0.1/",
    ]
    for bad in invalid_urls:
        with pytest.raises(ValueError):
            app.validate_target_url(bad)

    monkeypatch.setenv("ALLOW_PRIVATE_TARGETS", "true")
    assert app.validate_target_url("http://127.0.0.1:8080/login") == "http://127.0.0.1:8080/login"


def test_safe_request_blocks_ssrf_redirects(monkeypatch):
    monkeypatch.delenv("ALLOW_PRIVATE_TARGETS", raising=False)
    redir = MagicMock(status_code=302, headers={"Location": "http://127.0.0.1/internal"})

    with patch(
        "socket.getaddrinfo",
        side_effect=[
            [(2, 1, 6, "", ("93.184.216.34", 80))],
            [(2, 1, 6, "", ("127.0.0.1", 80))],
        ],
    ):
        with patch.object(app.session, "request", return_value=redir):
            with pytest.raises(ValueError, match="private|loopback"):
                app.safe_request("GET", "http://example.com")


def test_load_payloads_is_clean_deduplicated_and_gated(monkeypatch):
    monkeypatch.delenv("ENABLE_TIME_BASED_CHECKS", raising=False)
    default_payloads = app.load_payloads()

    assert len(default_payloads) == len(set(default_payloads))
    assert all(not p.startswith("#") for p in default_payloads)

    forbidden = ("drop ", "shutdown", "xp_cmdshell", "into outfile", "load_file", "benchmark", "sleep(", "waitfor ")
    for payload in default_payloads:
        lowered = payload.lower()
        assert not any(tok in lowered for tok in forbidden), f"Unexpected payload token in {payload}"

    monkeypatch.setenv("ENABLE_TIME_BASED_CHECKS", "true")
    with_time = app.load_payloads()
    assert len(with_time) == len(default_payloads) + len(app.TIME_BASED_PAYLOADS)


def test_form_details_extracts_controls_and_ignores_unnamed():
    from bs4 import BeautifulSoup

    html_doc = """
    <form method="POST" action="/submit">
      <input type="hidden" name="csrf" value="abc">
      <input type="text" name="username">
      <textarea name="bio">notes</textarea>
      <select name="role">
        <option value="user">User</option>
        <option value="editor" selected>Editor</option>
      </select>
      <input type="text" placeholder="no-name-ignored">
    </form>
    """
    form = BeautifulSoup(html_doc, "html.parser").find("form")
    details = app.form_details(form)

    assert details["method"] == "post"
    assert details["action"] == "/submit"
    assert details["inputs"] == [
        {"type": "hidden", "name": "csrf", "value": "abc"},
        {"type": "text", "name": "username", "value": ""},
        {"type": "textarea", "name": "bio", "value": "notes"},
        {"type": "select", "name": "role", "value": "editor"},
    ]


def test_analyze_response_prevents_false_positives_and_detects_real_signals():
    baseline = MagicMock(status_code=200, text="<html>Welcome, admin</html>")

    for safe_body in [
        "Welcome, admin!",
        "No results for ' OR '1'='1",
        "JSON syntax error",
    ]:
        resp = MagicMock(status_code=200, text=safe_body)
        is_vuln, _ = app.analyze_response(resp, "' OR '1'='1", baseline=baseline)
        assert not is_vuln

    non_utf8 = MagicMock(status_code=200, text=None, content=b"\xff\xfeYou have an error in your SQL syntax")
    is_vuln, ev = app.analyze_response(non_utf8, "'", baseline=baseline)
    assert is_vuln and "sql syntax" in ev.lower()

    status_transition = MagicMock(status_code=500, text="Internal Server Error")
    is_vuln, ev = app.analyze_response(status_transition, "'", baseline=baseline)
    assert is_vuln and "200 -> http 500" in ev.lower()

    unchanged_500 = MagicMock(status_code=500, text="Internal Server Error")
    assert not app.vulnerable(unchanged_500, "'", baseline=MagicMock(status_code=500, text="Internal Server Error"))

    slow = MagicMock(status_code=200, text="ok")
    is_vuln, ev = app.analyze_response(
        slow,
        app.TIME_BASED_PAYLOADS[1],
        baseline=baseline,
        response_time=5.2,
        baseline_time=0.1,
    )
    assert is_vuln and "delayed" in ev.lower()


def test_scan_endpoint_detects_vulnerable_form_and_avoids_clean_false_positives(client, mock_target_url, monkeypatch):
    monkeypatch.setenv("ALLOW_PRIVATE_TARGETS", "true")
    monkeypatch.setattr(app, "load_payloads", lambda: ["'", "clean_probe"])

    resp_vuln = client.post("/", json={"url": f"{mock_target_url}/vuln-page"})
    assert resp_vuln.status_code == 200
    body = resp_vuln.get_json()
    assert body["forms_found"] == 1
    assert body["forms_scanned"] == 1
    assert body["parameters_tested"] == 1
    assert body["payloads_tested"] == 2
    assert body["vulnerable_count"] == 1
    assert body["findings"][0]["parameter"] == "query"
    assert body["findings"][0]["payload"] == "'"
    assert body["findings"][0]["remediation"]

    resp_clean = client.post("/", json={"url": f"{mock_target_url}/clean-page"})
    assert resp_clean.status_code == 200
    clean_body = resp_clean.get_json()
    assert clean_body["forms_found"] == 3
    assert clean_body["forms_scanned"] == 1
    assert clean_body["vulnerable_count"] == 0
    assert clean_body["findings"] == []


def test_scan_endpoint_error_handling_and_report_escaping(client, mock_target_url, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ALLOW_PRIVATE_TARGETS", "true")

    assert client.post("/", data="not json", content_type="text/plain").status_code == 400
    assert client.post("/", json={"url": ""}).status_code == 400
    assert client.post("/", json={"url": f"{mock_target_url}/json-endpoint"}).status_code == 400
    assert client.post("/", json={"url": f"{mock_target_url}/missing"}).status_code == 502

    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 80))]):
        with patch.object(app.session, "request", side_effect=requests.Timeout("timed out")):
            monkeypatch.delenv("ALLOW_PRIVATE_TARGETS", raising=False)
            assert client.post("/", json={"url": "http://example.com"}).status_code == 504

    xss_payload = {
        "target_url": "http://example.com/?q=<script>alert(1)</script>",
        "forms_found": 1,
        "forms_scanned": 1,
        "parameters_tested": 1,
        "payloads_tested": 1,
        "vulnerable_count": 1,
        "findings": [
            {
                "url": "http://example.com/search",
                "method": "POST",
                "parameter": "q",
                "payload": "'<script>alert(2)</script>",
                "evidence": "<b>error</b>",
                "severity": "High",
                "vulnerability": "SQL Injection Detected",
                "remediation": app.DEFAULT_REMEDIATION,
            }
        ],
    }
    dl = client.post("/download_report", json=xss_payload)
    assert dl.status_code == 200
    html_report = dl.get_data(as_text=True)
    assert "<script>" not in html_report
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in html_report
    assert not (tmp_path / "sql_injection_report.html").exists()


def test_static_routes_served_by_flask(client):
    assert client.get("/").status_code == 200
    assert client.get("/style.css").status_code == 200
    assert client.get("/script.js").status_code == 200
    assert client.get("/favicon.ico").status_code == 200
    assert client.get("/favicon.svg").status_code == 200