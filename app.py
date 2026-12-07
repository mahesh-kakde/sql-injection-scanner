from flask import Flask, request, jsonify, send_file # type: ignore
from pathlib import Path
from urllib.parse import urljoin, urlsplit # type: ignore
from bs4 import BeautifulSoup # type: ignore
from flask_cors import CORS # type: ignore
import ipaddress
import os
import requests # type: ignore
import socket

app = Flask(__name__)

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

def form_details(form):
    detailsOfForm = {}
    action = form.attrs.get("action")
    method = form.attrs.get("method", "get")
    inputs = []

    for input_tag in form.find_all("input"):
        input_type = input_tag.attrs.get("type", "text")
        input_name = input_tag.attrs.get("name")
        input_value = input_tag.attrs.get("value", "")
        inputs.append({
            "type": input_type,
            "name": input_name,
            "value": input_value,
        })

    detailsOfForm['action'] = action
    detailsOfForm['method'] = method
    detailsOfForm['inputs'] = inputs
    return detailsOfForm

def vulnerable(response, payload):
    errors = {
        "quoted string not properly terminated",
        "unclosed quotation mark after the character string",
        "you have an error in your SQL syntax",
        "mysql_fetch_array()",
        "sql syntax",
        "syntax error",
        "warning: mysql",
        "sql error",
        "you have an error in your sql syntax",
        "invalid query",
    }

    for error in errors:
        if error in response.content.decode().lower():
            return True

    if response.status_code == 500:
        return True

    if "admin" in response.text.lower():
        return True

    if "Welcome, admin" in response.text:
        return True

    if payload in response.text:
        return True

    return False

def sql_injection_scan(url):
    forms = get_forms(url)
    result = []
    payloads = load_payloads()

    for form in forms:
        details = form_details(form)

        for payload in payloads:
            data = {}
            for input_tag in details["inputs"]:
                if input_tag["type"] == "hidden" or input_tag["value"]:
                    data[input_tag['name']] = input_tag["value"] + payload
                elif input_tag["type"] != "submit":
                    data[input_tag["name"]] = f"test{payload}"

            action_url = urljoin(url, details["action"])

            if details["method"].lower() == "post":
                res = safe_request("POST", action_url, data = data)
            elif details["method"].lower() == "get":
                res = safe_request("GET", action_url, params = data)

            if vulnerable(res, payload):
                result.append({
                    "url": action_url,
                    "payload": payload,
                    "vulnerability": "SQL Injection Detected",
                    "description": f"SQL Injection vulnerability detected using the payload\n'{payload}'.\nThis attack can manipulate the SQL query to bypass authentication or access sensitive data.\n\n"
                })
            else:
                result.append({
                    "url": action_url,
                    "payload": payload,
                    "vulnerability": "No Vulnerability Detected",
                    "description": "No SQL injection vulnerability detected with this payload.\nThe system appears to be protected against this attack vector."
                })
    
    return result

def generate_report(results):
    report_filename = "sql_injection_report.html"
    with open(report_filename, "w") as f:
        f.write("<html><body>")
        f.write("<h1>SQL Injection Vulnerability Report</h1>")
        f.write("<ul>")
        for result in results:
            f.write(f"<li>{result['url']}: {result['vulnerability']} - {result['description']}</li>")
        f.write("</ul>")
        f.write("</body></html>")
    return report_filename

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
        results = sql_injection_scan(validated_url)
    except ValueError as exc:
        return jsonify({"message": str(exc)}), 400
    except TargetRequestError as exc:
        return jsonify({"message": str(exc)}), exc.status_code

    return jsonify({"results": results})

@app.route('/download_report')
def download_report():
    return send_file("sql_injection_report.html", as_attachment = True)

if __name__ == '__main__':
    debug_mode = os.environ.get("FLASK_DEBUG", "").lower() in {"1", "true", "yes"}
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    app.run(host=host, port=port, debug=debug_mode)