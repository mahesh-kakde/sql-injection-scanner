from flask import Flask, request, jsonify, send_file, send_from_directory # type: ignore
from pathlib import Path
from urllib.parse import urljoin, urlsplit # type: ignore
from bs4 import BeautifulSoup # type: ignore
from flask_cors import CORS # type: ignore
import html
import io
import ipaddress
import os
import re
import requests # type: ignore
import socket
import time

FRONTEND_DIR = Path(__file__).resolve().parent / "frontend"
app = Flask(__name__, static_folder=str(FRONTEND_DIR), static_url_path="")

DEFAULT_ALLOWED_ORIGINS = ["http://127.0.0.1:5000", "http://localhost:5000"]


def get_allowed_origins():
    raw = os.environ.get("CORS_ALLOWED_ORIGINS")
    if not raw:
        return DEFAULT_ALLOWED_ORIGINS
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


CORS(app, origins=get_allowed_origins())

session = requests.Session()


def _allow_private_targets():
    return os.environ.get("ALLOW_PRIVATE_TARGETS", "").lower() in {"1", "true", "yes"}


def _is_disallowed_ip(ip_str):
    ip = ipaddress.ip_address(ip_str.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_target_url(url):
    """Validate URL scheme/host and reject private/non-global targets unless allowed."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string")

    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("Only http and https URLs are supported")
    if not parsed.hostname:
        raise ValueError("URL must include a valid hostname")
    if parsed.username or parsed.password:
        raise ValueError("URLs with embedded credentials are not allowed")

    port = parsed.port or (443 if scheme == "https" else 80)
    try:
        addr_info = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError("Could not resolve target hostname") from exc

    if not addr_info:
        raise ValueError("Could not resolve target hostname")

    if not _allow_private_targets():
        for entry in addr_info:
            ip_str = entry[4][0]
            if _is_disallowed_ip(ip_str):
                raise ValueError("Scanning private, loopback, or non-global addresses is disabled")

    return parsed.geturl()


DEFAULT_REQUEST_TIMEOUT = 10


class TargetRequestError(Exception):
    """Raised when an HTTP request to a target URL fails."""

    def __init__(self, message, status_code=502):
        super().__init__(message)
        self.status_code = status_code


def safe_request(method, url, max_redirects=5, timeout=DEFAULT_REQUEST_TIMEOUT, **kwargs):
    """Issue an HTTP request while validating the initial URL and every redirect hop."""
    current_url = validate_target_url(url)
    current_method = method.upper()
    request_kwargs = dict(kwargs)
    request_kwargs["allow_redirects"] = False
    request_kwargs["timeout"] = timeout

    for _ in range(max_redirects + 1):
        try:
            response = session.request(current_method, current_url, **request_kwargs)
        except requests.Timeout as exc:
            raise TargetRequestError("Target request timed out", status_code=504) from exc
        except requests.RequestException as exc:
            raise TargetRequestError(f"Target request failed: {exc}", status_code=502) from exc

        location = response.headers.get("Location")
        if response.status_code in {301, 302, 303, 307, 308} and location:
            current_url = validate_target_url(urljoin(current_url, location))
            request_kwargs.pop("params", None)
            if response.status_code in {301, 302, 303} and current_method != "HEAD":
                current_method = "GET"
                request_kwargs.pop("data", None)
                request_kwargs.pop("json", None)
            continue
        return response

    raise ValueError("Too many redirects")

DEFAULT_PAYLOADS_PATH = Path(__file__).resolve().parent / "payloads.txt"
TIME_BASED_PAYLOADS = (
    "'; WAITFOR DELAY '0:0:5'; --",
    "' AND SLEEP(5); --",
    "' OR SLEEP(5); --",
)


def load_payloads(filepath=None, include_time_based=None):
    """Load deduplicated non-destructive SQL injection payloads relative to app.py."""
    path = Path(filepath) if filepath is not None else DEFAULT_PAYLOADS_PATH
    with path.open("r", encoding="utf-8") as file:
        payloads = [
            line.strip()
            for line in file
            if line.strip() and not line.lstrip().startswith("#")
        ]

    if include_time_based is None:
        include_time_based = (
            os.environ.get("ENABLE_TIME_BASED_CHECKS", "").lower() in {"1", "true", "yes"}
        )
    if include_time_based:
        payloads.extend(TIME_BASED_PAYLOADS)

    return list(dict.fromkeys(payloads))

def get_forms(url):
    response = safe_request("GET", url)
    if response.status_code >= 400 and response.status_code != 401:
        raise TargetRequestError(
            f"Target returned HTTP {response.status_code}",
            status_code=502,
        )

    content_type = response.headers.get("Content-Type", "").lower()
    if content_type and "html" not in content_type and "xml" not in content_type:
        raise ValueError("Target URL did not return an HTML page")

    soup = BeautifulSoup(response.content, "html.parser")
    return soup.find_all("form")

NON_INJECTABLE_TYPES = {"submit", "button", "reset", "image", "file", "hidden"}
SUPPORTED_FORM_METHODS = {"get", "post"}


def _default_field_value(field_type, raw_value):
    if raw_value:
        return raw_value
    if field_type == "hidden":
        return ""
    if field_type == "email":
        return "test@example.com"
    if field_type == "number":
        return "1"
    return "test"


def _extract_select_value(select_tag):
    selected = select_tag.find("option", selected=True)
    option = selected or select_tag.find("option")
    if option is None:
        return ""
    return option.attrs.get("value", option.get_text(strip=True))


def form_details(form):
    """Extract normalized form action, method, and named controls."""
    action = form.attrs.get("action") or ""
    method = (form.attrs.get("method") or "get").strip().lower()
    inputs = []

    for tag in form.find_all(["input", "textarea", "select"]):
        input_name = tag.attrs.get("name")
        if not input_name:
            continue

        if tag.name == "input":
            input_type = (tag.attrs.get("type") or "text").strip().lower()
            input_value = tag.attrs.get("value") or ""
        elif tag.name == "textarea":
            input_type = "textarea"
            input_value = tag.get_text() or ""
        else:
            input_type = "select"
            input_value = _extract_select_value(tag)

        inputs.append({
            "type": input_type,
            "name": input_name,
            "value": input_value,
        })

    return {
        "action": action,
        "method": method,
        "inputs": inputs,
    }

TIME_DELAY_THRESHOLD = 4.0

SQL_ERROR_PATTERNS = (
    re.compile(r"you have an error in your sql syntax"),
    re.compile(r"warning:\s*mysql"),
    re.compile(r"mysql_fetch_array\(\)"),
    re.compile(r"mysqli_fetch"),
    re.compile(r"check the manual that corresponds to your (?:mysql|mariadb) server version"),
    re.compile(r"quoted string not properly terminated"),
    re.compile(r"unclosed quotation mark after the character string"),
    re.compile(r"incorrect syntax near"),
    re.compile(r"microsoft ole db provider for sql server"),
    re.compile(r"odbc sql server driver"),
    re.compile(r"pg_query\(\)|pg_exec\(\)|postgresql query failed"),
    re.compile(r"unterminated quoted string at or near"),
    re.compile(r"invalid input syntax for type"),
    re.compile(r"sqlite3\.operationalerror|sqlite_error|unrecognized token:"),
    re.compile(r'near ".*?": syntax error'),
    re.compile(r"ora-\d{5}"),
    re.compile(r"sqlstate\[\w+\]"),
    re.compile(r"java\.sql\.sqlexception"),
    re.compile(r"sql syntax|sql error|invalid query"),
)


def _response_text(response):
    text = getattr(response, "text", None)
    if isinstance(text, str):
        return text
    content = getattr(response, "content", b"")
    if isinstance(content, bytes):
        return content.decode("utf-8", errors="replace")
    return str(content or "")


def analyze_response(
    response,
    payload="",
    baseline=None,
    response_time=None,
    baseline_time=None,
):
    """Compare a probe response against a baseline and return (is_vulnerable, evidence)."""
    resp_lower = _response_text(response).lower()
    base_lower = _response_text(baseline).lower() if baseline is not None else ""

    for pattern in SQL_ERROR_PATTERNS:
        match = pattern.search(resp_lower)
        if match and not pattern.search(base_lower):
            return True, f"New database error signature detected: '{match.group(0)}'"

    base_status = baseline.status_code if baseline is not None else 200
    if base_status < 500 and response.status_code >= 500:
        return True, f"Server error transition: HTTP {base_status} -> HTTP {response.status_code}"

    if (
        payload in TIME_BASED_PAYLOADS
        and response_time is not None
        and baseline_time is not None
    ):
        delta = response_time - baseline_time
        if delta >= TIME_DELAY_THRESHOLD:
            return True, f"Response delayed by +{delta:.2f}s over {baseline_time:.2f}s baseline"

    return False, None


def vulnerable(response, payload="", baseline=None, response_time=None, baseline_time=None):
    is_vuln, _ = analyze_response(
        response,
        payload=payload,
        baseline=baseline,
        response_time=response_time,
        baseline_time=baseline_time,
    )
    return is_vuln

def _prepare_form_inputs(fields):
    """Build baseline form payload and ordered unique injectable parameter names."""
    base_data = {}
    injectable_fields = []
    seen_injectable = set()

    for field in fields:
        name = field["name"]
        field_type = field["type"]
        if field_type in {"button", "reset", "image", "file"}:
            continue
        if field_type == "submit":
            if field["value"] and name not in base_data:
                base_data[name] = field["value"]
            continue

        if name not in base_data:
            base_data[name] = _default_field_value(field_type, field["value"])

        if field_type not in NON_INJECTABLE_TYPES and name not in seen_injectable:
            seen_injectable.add(name)
            injectable_fields.append(name)

    return base_data, injectable_fields


def _submit_form(method, action_url, data):
    if method == "post":
        return safe_request("POST", action_url, data=data)
    return safe_request("GET", action_url, params=data)


def _timed_submit(method, action_url, data):
    start = time.monotonic()
    response = _submit_form(method, action_url, data)
    return response, time.monotonic() - start


DEFAULT_REMEDIATION = (
    "Use parameterized queries (prepared statements) or an ORM with bound parameters, "
    "validate input types, and suppress raw database error messages in HTTP responses."
)


def sql_injection_scan(url):
    forms = get_forms(url)
    findings = []
    payloads = load_payloads()
    forms_scanned = 0
    parameters_tested = 0

    for form in forms:
        details = form_details(form)
        method = details["method"]
        if method not in SUPPORTED_FORM_METHODS:
            continue

        action_url = urljoin(url, details["action"])
        if urlsplit(action_url).scheme.lower() not in {"http", "https"}:
            continue

        base_data, injectable_fields = _prepare_form_inputs(details["inputs"])
        if not injectable_fields:
            continue

        forms_scanned += 1
        parameters_tested += len(injectable_fields)
        baseline_res, baseline_time = _timed_submit(method, action_url, base_data)

        for param_name in injectable_fields:
            for payload in payloads:
                test_data = dict(base_data)
                prefix = base_data.get(param_name, "") or "test"
                test_data[param_name] = f"{prefix}{payload}"

                res, elapsed = _timed_submit(method, action_url, test_data)
                is_vuln, evidence = analyze_response(
                    res,
                    payload=payload,
                    baseline=baseline_res,
                    response_time=elapsed,
                    baseline_time=baseline_time,
                )

                if is_vuln:
                    findings.append({
                        "url": action_url,
                        "method": method.upper(),
                        "parameter": param_name,
                        "payload": payload,
                        "evidence": evidence,
                        "severity": "High",
                        "vulnerability": "SQL Injection Detected",
                        "remediation": DEFAULT_REMEDIATION,
                        "description": (
                            f"SQL Injection vulnerability detected on parameter '{param_name}' "
                            f"({method.upper()} {action_url}) using payload '{payload}': {evidence}."
                        ),
                    })

    return {
        "target_url": url,
        "forms_found": len(forms),
        "forms_scanned": forms_scanned,
        "parameters_tested": parameters_tested,
        "payloads_tested": len(payloads),
        "vulnerable_count": len(findings),
        "findings": findings,
    }


def _esc(value):
    return html.escape(str(value if value is not None else ""), quote=True)


def generate_report(scan_data):
    """Render an HTML-escaped vulnerability report string without writing to disk."""
    if isinstance(scan_data, list):
        summary = {
            "target_url": "",
            "forms_found": 0,
            "forms_scanned": 0,
            "parameters_tested": 0,
            "payloads_tested": 0,
            "vulnerable_count": len(scan_data),
            "findings": scan_data,
        }
    else:
        findings = scan_data.get("findings") or []
        summary = {
            "target_url": scan_data.get("target_url", ""),
            "forms_found": scan_data.get("forms_found", 0),
            "forms_scanned": scan_data.get("forms_scanned", 0),
            "parameters_tested": scan_data.get("parameters_tested", 0),
            "payloads_tested": scan_data.get("payloads_tested", 0),
            "vulnerable_count": scan_data.get("vulnerable_count", len(findings)),
            "findings": findings,
        }

    items_html = []
    for item in summary["findings"]:
        items_html.append(
            "<li>"
            f"<strong>{_esc(item.get('vulnerability', 'Finding'))}</strong> "
            f"[{_esc(item.get('severity', 'High'))}] — "
            f"<code>{_esc(item.get('method', ''))} {_esc(item.get('url', ''))}</code> | "
            f"Parameter: <code>{_esc(item.get('parameter', ''))}</code> | "
            f"Payload: <code>{_esc(item.get('payload', ''))}</code><br>"
            f"Evidence: {_esc(item.get('evidence', ''))}<br>"
            f"Remediation: {_esc(item.get('remediation', DEFAULT_REMEDIATION))}"
            "</li>"
        )

    findings_block = (
        f"<ul>{''.join(items_html)}</ul>"
        if items_html
        else "<p>No SQL injection vulnerabilities detected.</p>"
    )

    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'>"
        "<title>SQL Injection Vulnerability Report</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;line-height:1.5;}"
        "code{background:#f4f4f4;padding:0.1rem 0.3rem;border-radius:3px;}li{margin-bottom:1rem;}</style>"
        "</head><body>"
        "<h1>SQL Injection Vulnerability Report</h1>"
        f"<p><strong>Target:</strong> <code>{_esc(summary['target_url'])}</code></p>"
        f"<p><strong>Forms found:</strong> {_esc(summary['forms_found'])} | "
        f"<strong>Forms scanned:</strong> {_esc(summary['forms_scanned'])} | "
        f"<strong>Parameters tested:</strong> {_esc(summary['parameters_tested'])} | "
        f"<strong>Payloads tested:</strong> {_esc(summary['payloads_tested'])} | "
        f"<strong>Vulnerabilities:</strong> {_esc(summary['vulnerable_count'])}</p>"
        f"{findings_block}"
        "</body></html>"
    )


@app.route('/', methods=['GET'])
def serve_index():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route('/', methods=['POST'])
def scan_url():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"message": "Request body must be a JSON object"}), 400

    url = body.get("url")
    if not isinstance(url, str) or not url.strip():
        return jsonify({"message": "URL is required"}), 400

    try:
        validated_url = validate_target_url(url)
        scan_summary = sql_injection_scan(validated_url)
    except ValueError as exc:
        return jsonify({"message": str(exc)}), 400
    except TargetRequestError as exc:
        return jsonify({"message": str(exc)}), exc.status_code

    return jsonify(scan_summary)


@app.route('/download_report', methods=['POST'])
def download_report():
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not isinstance(body.get("findings"), list):
        return jsonify({"message": "Request body must be a scan report object with a 'findings' list"}), 400
    if not all(isinstance(item, dict) for item in body["findings"]):
        return jsonify({"message": "All items in 'findings' must be JSON objects"}), 400

    report_html = generate_report(body)
    buffer = io.BytesIO(report_html.encode("utf-8"))
    buffer.seek(0)
    return send_file(
        buffer,
        mimetype="text/html",
        as_attachment=True,
        download_name="sql_injection_report.html",
    )

if __name__ == '__main__':
    debug_mode = os.environ.get("FLASK_DEBUG", "").lower() in {"1", "true", "yes"}
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    app.run(host=host, port=port, debug=debug_mode)