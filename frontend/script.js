document.addEventListener('DOMContentLoaded', () => {
    const scanForm = document.getElementById('scanForm');
    const urlInput = document.getElementById('urlInput');
    const submitBtn = document.getElementById('submitBtn');
    const outputDiv = document.getElementById('output');

    const API_BASE = window.location.protocol === 'file:' ? 'http://127.0.0.1:5000' : '';
    let isScanning = false;

    function validateUrl(rawValue) {
        const trimmed = rawValue.trim();
        if (!trimmed) {
            return { error: 'Please enter a URL to scan.' };
        }
        try {
            const parsed = new URL(trimmed);
            if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
                return { error: 'Only http:// and https:// URLs are supported.' };
            }
            return { url: trimmed };
        } catch {
            return { error: 'Please enter a valid URL (including http:// or https://).' };
        }
    }

    function showStatus(message, className) {
        outputDiv.replaceChildren();
        outputDiv.className = className;
        const p = document.createElement('p');
        p.textContent = message;
        outputDiv.appendChild(p);
    }

    function createLabeledLine(label, value, useCode = false) {
        const p = document.createElement('p');
        p.className = 'finding-detail';

        const strong = document.createElement('strong');
        strong.textContent = `${label}: `;
        p.appendChild(strong);

        if (useCode) {
            const code = document.createElement('code');
            code.textContent = value;
            p.appendChild(code);
        } else {
            p.appendChild(document.createTextNode(value));
        }
        return p;
    }

    async function downloadReport(scanData, button) {
        const originalText = button.textContent;
        button.disabled = true;
        button.textContent = 'Generating Report...';
        try {
            const response = await fetch(`${API_BASE}/download_report`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(scanData),
            });
            if (!response.ok) {
                const err = await response.json().catch(() => null);
                throw new Error((err && err.message) || `Report download failed (${response.status})`);
            }
            const blob = await response.blob();
            const blobUrl = URL.createObjectURL(blob);
            const anchor = document.createElement('a');
            anchor.href = blobUrl;
            anchor.download = 'sql_injection_report.html';
            document.body.appendChild(anchor);
            anchor.click();
            anchor.remove();
            URL.revokeObjectURL(blobUrl);
        } catch (error) {
            showStatus(`Error: ${error.message || 'Unable to download HTML report.'}`, 'error');
        } finally {
            button.disabled = false;
            button.textContent = originalText;
        }
    }

    function renderScanResult(result) {
        outputDiv.replaceChildren();

        const findings = Array.isArray(result.findings) ? result.findings : [];
        const formsFound = Number(result.forms_found || 0);
        const formsScanned = Number(result.forms_scanned || 0);
        const paramsTested = Number(result.parameters_tested || 0);
        const payloadsTested = Number(result.payloads_tested || 0);

        if (findings.length > 0) {
            outputDiv.className = 'vulnerable error';
        } else if (formsFound === 0) {
            outputDiv.className = 'info';
        } else {
            outputDiv.className = 'success';
        }

        const summary = document.createElement('div');
        summary.className = 'scan-summary';

        const heading = document.createElement('h2');
        heading.className = 'summary-heading';
        if (findings.length > 0) {
            heading.textContent = `${findings.length} SQL Injection Finding${findings.length === 1 ? '' : 's'} Detected`;
        } else if (formsFound === 0) {
            heading.textContent = 'No HTML Forms Found';
        } else {
            heading.textContent = 'No SQL Injection Vulnerabilities Detected';
        }
        summary.appendChild(heading);

        const stats = document.createElement('p');
        stats.className = 'summary-stats';
        stats.textContent =
            `Forms found: ${formsFound} | Forms scanned: ${formsScanned} | ` +
            `Parameters tested: ${paramsTested} | Payloads tested: ${payloadsTested}`;
        summary.appendChild(stats);
        outputDiv.appendChild(summary);

        if (findings.length > 0) {
            const list = document.createElement('div');
            list.className = 'findings-list';

            findings.forEach((item) => {
                const card = document.createElement('article');
                card.className = 'finding-card';

                const badge = document.createElement('span');
                badge.className = 'severity-badge';
                badge.textContent = `${item.severity || 'High'} — ${item.vulnerability || 'SQL Injection Detected'}`;
                card.appendChild(badge);

                card.appendChild(
                    createLabeledLine('Endpoint', `${item.method || 'GET'} ${item.url || ''}`, true)
                );
                card.appendChild(createLabeledLine('Parameter', item.parameter || '', true));
                card.appendChild(createLabeledLine('Payload', item.payload || '', true));
                if (item.evidence) {
                    card.appendChild(createLabeledLine('Evidence', item.evidence));
                }
                if (item.remediation) {
                    card.appendChild(createLabeledLine('Remediation', item.remediation));
                }

                list.appendChild(card);
            });

            outputDiv.appendChild(list);
        }

        const actions = document.createElement('div');
        actions.className = 'report-actions';
        const downloadBtn = document.createElement('button');
        downloadBtn.type = 'button';
        downloadBtn.className = 'download-btn';
        downloadBtn.textContent = 'Download HTML Report';
        downloadBtn.addEventListener('click', () => downloadReport(result, downloadBtn));
        actions.appendChild(downloadBtn);
        outputDiv.appendChild(actions);
    }

    async function handleScan(event) {
        if (event) {
            event.preventDefault();
        }
        if (isScanning) {
            return;
        }

        const validation = validateUrl(urlInput.value);
        if (validation.error) {
            showStatus(validation.error, 'error');
            return;
        }

        isScanning = true;
        const originalBtnText = submitBtn.textContent;
        submitBtn.disabled = true;
        submitBtn.textContent = 'Scanning...';
        showStatus('Scanning target forms, please wait...', 'info');

        try {
            const response = await fetch(`${API_BASE}/`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: validation.url }),
            });

            const data = await response.json().catch(() => null);
            if (!response.ok) {
                throw new Error((data && data.message) || `Scan failed with HTTP ${response.status}`);
            }

            renderScanResult(data);
        } catch (error) {
            showStatus(`Error: ${error.message || 'Unable to scan the URL.'}`, 'error');
        } finally {
            isScanning = false;
            submitBtn.disabled = false;
            submitBtn.textContent = originalBtnText;
        }
    }

    if (scanForm) {
        scanForm.addEventListener('submit', handleScan);
    } else {
        submitBtn.addEventListener('click', handleScan);
        urlInput.addEventListener('keydown', (event) => {
            if (event.key === 'Enter') {
                handleScan(event);
            }
        });
    }
});