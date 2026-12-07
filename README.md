# SQL Injection Scanner

> Python Flask web application for scanning HTML forms for SQL injection indicators using non-destructive probes and baseline response comparison.

## Disclaimer
**For authorized testing and educational use only.** Run this tool only against applications you own or have explicit permission to test.

## Features
- Extracts `<input>`, `<textarea>`, and `<select>` form controls and injects one parameter at a time while keeping hidden fields (such as CSRF tokens) intact.
- Compares each probe against a clean baseline response to detect new database error signatures, HTTP `5xx` transitions, and optional calibrated time delays (`ENABLE_TIME_BASED_CHECKS=true`).
- Uses curated, non-destructive syntax, boolean, and read-only UNION probes from `payloads.txt`.
- Protects against SSRF by blocking private, loopback, link-local, and non-global addresses across requests and redirects by default.
- Displays structured findings with evidence and remediation advice, and exports HTML-escaped reports (`sql_injection_report.html`).

## Technologies Used
- **Backend:** Python 3.x, Flask, Flask-CORS, BeautifulSoup4, Requests
- **Frontend:** HTML, CSS, JavaScript
- **Testing:** pytest, Playwright

## Project Structure
```text
sql-injection-scanner/
├── app.py                   # Flask server, SSRF validation, and scan engine
├── payloads.txt             # Curated non-destructive SQL injection probes
├── frontend/
│   ├── index.html           # Scanner UI
│   ├── style.css            # Stylesheet
│   ├── script.js            # Frontend scan and report download logic
│   ├── favicon.ico          # Multi-size favicon
│   └── favicon.svg          # Vector favicon
├── tests/
│   ├── conftest.py          # Mock target server fixture
│   ├── test_scanner.py      # Unit and Flask integration tests
│   └── test_e2e_browser.py  # Playwright end-to-end browser tests
├── pytest.ini
├── requirements.txt
├── requirements-dev.txt
├── README.md
├── LICENSE
└── .gitignore
```

## Installation & Usage
1. **Clone the repository and enter the directory:**
```bash
git clone https://github.com/mahesh-kakde/sql-injection-scanner.git
cd sql-injection-scanner
```

2. **Create a virtual environment and install dependencies:**
```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

3. **Start the Flask server:**
```bash
python app.py
```

4. **Open the scanner UI:**
- Visit `http://127.0.0.1:5000` in your browser.
- Enter an authorized target `http://` or `https://` URL and click **Scan URL**.

## Configuration (Optional Environment Variables)
| Variable | Default | Description |
| --- | --- | --- |
| `ALLOW_PRIVATE_TARGETS` | `false` | Set to `true` to allow scanning local/private lab targets (e.g., `127.0.0.1`). |
| `ENABLE_TIME_BASED_CHECKS` | `false` | Set to `true` to include `SLEEP` / `WAITFOR DELAY` probes. |
| `CORS_ALLOWED_ORIGINS` | `http://127.0.0.1:5000,http://localhost:5000` | Comma-separated allowed CORS origins. |
| `FLASK_HOST` | `127.0.0.1` | Host interface to bind. |
| `FLASK_PORT` | `5000` | Port to listen on. |
| `FLASK_DEBUG` | `false` | Set to `true` only for local development debugging. |

## Running Tests
Install dev dependencies (includes `pytest` and `playwright`) and run the test suite:
```bash
pip install -r requirements-dev.txt
pytest -v
```
*(If no system Chrome/Edge or Playwright Chromium binary is installed, `tests/test_e2e_browser.py` skips browser execution unless `playwright install chromium` has been run.)*

## License
This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

## Author
Mahesh Kakde  
[LinkedIn](https://linkedin.com/in/mahesh-kakde)  
[GitHub](https://github.com/mahesh-kakde)