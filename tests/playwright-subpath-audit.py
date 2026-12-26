#!/usr/bin/env python3
"""
Playwright Chromium Subpath Audit for VeilEscrow Zero-Install Browser Simulator (docs/).

Mounts docs/ at GitHub Pages subpath `/veilescrow-bnb/` over a local 127.0.0.1 HTTP server
and verifies:
  1. Static security & secret hygiene across repository and docs/:
     - Exact Strict CSP (`connect-src 'none'`) in docs/index.html
     - 0 CDN URLs, 0 innerHTML, 0 outerHTML, 0 insertAdjacentHTML, 0 document.write, 0 eval(, 0 new Function
     - 0 inline on*= event attributes, 0 inline style= attributes in docs/index.html & docs/app.js
     - 0 static private key PEM material / GH013 secrets, 0 unresolved placeholders
  2. Live Chromium Subpath Rendering at Desktop (1440x900) and Mobile (390x844):
     - 0 console errors, 0 uncaught pageerror exceptions
     - 0 failed HTTP responses (>=400) and 0 external network requests (strictly 127.0.0.1)
     - 0 horizontal overflow (scrollWidth <= innerWidth)
     - Pure-JS SHA-256 NIST vector verified inside Chromium (`sha256("abc")`)
  3. All 3 B2B / BNB Chain Interactive Scenarios:
     - Scenario 1: Confidential Contractor Payroll Batch -> VERIFIED CRYPTOGRAPHICALLY (0 salaries exposed)
     - Scenario 2: Private B2B Supplier Escrow + Selective Auditor View + 3-Role perspective switcher
     - Scenario 3: Tampered Proof / Replay Attack Blocked -> REJECTED with ERR_PROOF_SEAL_MISMATCH + ERR_CONSERVATION_VIOLATION + ERR_REPLAY_NULLIFIER
  4. Active XSS Probe:
     - Injects `<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>` into scenario JSON
     - Verifies `window.__xss === undefined` on live simulator DOM
     - Loads generated Printable Auditor HTML directly into a fresh Chromium page and asserts `window.__xss === undefined` and 0 page errors!
"""

from __future__ import annotations

import http.server
import json
import os
import re
import socketserver
import threading
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = ROOT / "docs"
SUBPATH = "/veilescrow-bnb"

EXPECTED_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'self'; object-src 'none';"
)

VIEWPORTS = [
    ("desktop-1440x900", {"width": 1440, "height": 900}),
    ("mobile-390x844", {"width": 390, "height": 844}),
]


def _launch_browser(p):
    candidates = [
        {"headless": True},
        {"headless": True, "channel": "chrome"},
        {"headless": True, "channel": "msedge"},
    ]
    ms_pw = Path(os.environ.get("LOCALAPPDATA", "")) / "ms-playwright"
    if ms_pw.is_dir():
        for exe in sorted(ms_pw.glob("chromium-*/chrome-win*/chrome.exe"), reverse=True):
            candidates.append({"headless": True, "executable_path": str(exe)})
    for kwargs in candidates:
        try:
            return p.chromium.launch(**kwargs)
        except Exception:
            continue
    raise RuntimeError("No Chromium/Chrome/Edge executable available for Playwright")


class SubpathHandler(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path: str) -> str:
        clean = path.split("?", 1)[0].split("#", 1)[0]
        if clean == SUBPATH or clean == SUBPATH + "/":
            rel = "index.html"
        elif clean.startswith(SUBPATH + "/"):
            rel = clean[len(SUBPATH) + 1 :]
        else:
            return str(DOCS_DIR / "__not_found__")
        return str((DOCS_DIR / rel).resolve())

    def log_message(self, format: str, *args) -> None:
        return


class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


def start_local_server():
    server = ReusableTCPServer(("127.0.0.1", 0), SubpathHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def run_static_security_audit() -> None:
    index_html = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    assert EXPECTED_CSP in index_html, "Missing exact Strict CSP in docs/index.html"
    assert (DOCS_DIR / "favicon.svg").is_file(), "Missing docs/favicon.svg"
    assert (DOCS_DIR / ".nojekyll").is_file(), "Missing docs/.nojekyll"

    forbidden_html_patterns = [
        (re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE), "inline on* event handler"),
        (re.compile(r"\bstyle\s*=", re.IGNORECASE), "inline style= attribute"),
        (re.compile(r"https?://(?:cdn\.|unpkg\.|cdnjs\.|fonts\.googleapis|fonts\.gstatic)", re.IGNORECASE), "external CDN URL"),
    ]
    for pat, desc in forbidden_html_patterns:
        assert not pat.search(index_html), f"Forbidden {desc} found in docs/index.html"

    app_js = (DOCS_DIR / "app.js").read_text(encoding="utf-8")
    forbidden_js_patterns = [
        (re.compile(r"\binnerHTML\b"), "innerHTML sink"),
        (re.compile(r"\bouterHTML\b"), "outerHTML sink"),
        (re.compile(r"\binsertAdjacentHTML\b"), "insertAdjacentHTML sink"),
        (re.compile(r"\bdocument\.write\b"), "document.write sink"),
        (re.compile(r"\beval\s*\("), "eval() call"),
        (re.compile(r"\bnew\s+Function\b"), "new Function() call"),
        (re.compile(r"\bstyle\s*="), "inline style= attribute"),
    ]
    for pat, desc in forbidden_js_patterns:
        assert not pat.search(app_js), f"Forbidden {desc} found in docs/app.js"

    # Repo-wide GH013 secret & placeholder hygiene scan
    priv_re = re.compile(r"-----BEGIN " + r"(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?" + r"PRIVATE KEY-----")
    placeholder_re = re.compile(r"\b(?:YO" + r"UR_[A-Z0-9_]+|TO" + r"DO|TB" + r"D)\b")
    for p in ROOT.rglob("*"):
        if not p.is_file():
            continue
        if any(part in {".git", "out", "cache", "node_modules", "__pycache__"} for part in p.parts):
            continue
        if p.name == "playwright-subpath-audit.py":
            continue
        if p.suffix in {".ts", ".js", ".sol", ".json", ".toml", ".md", ".html", ".css", ".svg", ".yml", ".yaml"}:
            content = p.read_text(encoding="utf-8", errors="ignore")
            assert not priv_re.search(content), f"GH013 private key marker found in {p}"
            assert not placeholder_re.search(content), f"Unresolved placeholder found in {p}"


def run_browser_audit() -> dict:
    run_static_security_audit()
    server, port = start_local_server()
    base_url = f"http://127.0.0.1:{port}{SUBPATH}/"
    summary = {
        "subpath": SUBPATH + "/",
        "viewportsChecked": [],
        "sha256NistVectorVerified": False,
        "scenariosVerified": False,
        "xssProbePassed": False,
    }

    try:
        with sync_playwright() as p:
            browser = _launch_browser(p)
            try:
                for vp_name, vp_size in VIEWPORTS:
                    context = browser.new_context(viewport=vp_size)
                    page = context.new_page()
                    console_errors: list[str] = []
                    page_errors: list[str] = []
                    failed_requests: list[str] = []
                    external_requests: list[str] = []

                    page.on(
                        "console",
                        lambda msg: console_errors.append(f"{msg.type}: {msg.text}")
                        if msg.type == "error"
                        else None,
                    )
                    page.on("pageerror", lambda err: page_errors.append(str(err)))
                    page.on(
                        "request",
                        lambda req: external_requests.append(req.url)
                        if not (
                            req.url.startswith(f"http://127.0.0.1:{port}/")
                            or req.url.startswith("data:")
                            or req.url.startswith("blob:")
                        )
                        else None,
                    )
                    page.on(
                        "response",
                        lambda res: failed_requests.append(f"{res.status} {res.url}")
                        if res.status >= 400
                        else None,
                    )

                    page.goto(base_url, wait_until="networkidle")

                    metrics = page.evaluate(
                        """() => {
                          const docEl = document.documentElement;
                          const body = document.body;
                          const h1 = document.querySelector('h1');
                          return {
                            innerWidth: window.innerWidth,
                            docScrollWidth: docEl.scrollWidth,
                            bodyScrollWidth: body.scrollWidth,
                            overflowPx: Math.max(docEl.scrollWidth, body.scrollWidth) - window.innerWidth,
                            h1Visible: Boolean(h1 && h1.getBoundingClientRect().height > 0),
                            xssFlag: typeof window.__xss,
                            shaAbc: window.VeilEscrowSimulator.sha256Hex('abc'),
                          };
                        }"""
                    )

                    assert len(console_errors) == 0, f"Console errors ({vp_name}): {console_errors}"
                    assert len(page_errors) == 0, f"Page errors ({vp_name}): {page_errors}"
                    assert len(failed_requests) == 0, f"Failed requests ({vp_name}): {failed_requests}"
                    assert len(external_requests) == 0, f"External requests ({vp_name}): {external_requests}"
                    assert metrics["overflowPx"] <= 0, (
                        f"Horizontal overflow {metrics['overflowPx']}px on {vp_name}: "
                        f"scrollWidth={metrics['docScrollWidth']} > innerWidth={metrics['innerWidth']}"
                    )
                    assert metrics["h1Visible"], f"Missing visible <h1> on {vp_name}"
                    assert metrics["xssFlag"] == "undefined"
                    assert (
                        metrics["shaAbc"]
                        == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                    ), f"SHA-256 NIST vector mismatch: {metrics['shaAbc']}"
                    summary["sha256NistVectorVerified"] = True

                    if vp_name == "desktop-1440x900":
                        # Scenario 1 (default): Confidential Contractor Payroll Batch
                        v1 = page.locator("#verdict-pill").inner_text()
                        assert "VERIFIED CRYPTOGRAPHICALLY" in v1, f"Scenario 1 failed: {v1}"
                        assert "52,000.000000 cUSDT" in page.locator("#kpi-settlement").inner_text()
                        assert "0 (Redacted)" in page.locator("#kpi-exposed").inner_text()

                        # Scenario 2: Private B2B Supplier Escrow + Selective Auditor View + Role switcher
                        page.click("#scenario-supplier")
                        v2 = page.locator("#verdict-pill").inner_text()
                        assert "VERIFIED CRYPTOGRAPHICALLY" in v2, f"Scenario 2 failed: {v2}"
                        assert "CONFIDENTIAL (<= 35,000.000000 cUSDT)" in page.locator("#kpi-settlement").inner_text()

                        page.click("#role-public")
                        assert "[ENCRYPTED euint64]" in page.locator("#ledger-tbody").inner_text()
                        page.click("#role-agent")
                        assert "[REDACTED FROM LLM]" in page.locator("#ledger-tbody").inner_text()
                        page.click("#role-auditor")
                        assert "PROVEN <= CAP" in page.locator("#ledger-tbody").inner_text()

                        # Scenario 3: Tampered Proof / Replay Attack Blocked
                        page.click("#scenario-attack")
                        v3 = page.locator("#verdict-pill").inner_text()
                        assert "REJECTED" in v3, f"Scenario 3 must reject tampered/replayed proof, got {v3}"
                        log_text = page.locator("#violation-list").inner_text()
                        assert "ERR_PROOF_SEAL_MISMATCH" in log_text
                        assert "ERR_CONSERVATION_VIOLATION" in log_text
                        assert "ERR_REPLAY_NULLIFIER" in log_text
                        summary["scenariosVerified"] = True

                        # Active XSS Probe on live DOM + Printable HTML report
                        xss_payload = json.dumps(
                            {
                                "mode": "batch_aggregate_conservation",
                                "batchId": 'BATCH-<img src=x onerror="window.__xss=1">',
                                "chainId": 97,
                                "assetSymbol": "cUSDT",
                                "decimals": 6,
                                "employerAddress": "0x111111111111111111111111111111111111E001",
                                "treasuryBalance": "50000.000000",
                                "policyCap": "40000.000000",
                                "epoch": "2026-12",
                                "auditorId": '<script>window.__xss=2</script>',
                                "simulateTamper": False,
                                "simulateReplay": False,
                                "items": [
                                    {
                                        "party": '<img src=x onerror="window.__xss=3">',
                                        "address": "0x2222222222222222222222222222222222221111",
                                        "role": '<svg/onload="window.__xss=4">',
                                        "amount": "12000.000000",
                                    }
                                ],
                            }
                        )
                        page.fill("#sim-input", xss_payload)
                        page.click("#sim-run-btn")

                        xss_check = page.evaluate(
                            """() => {
                              const res = window.VeilEscrowSimulator.getLastResult();
                              return {
                                xssType: typeof window.__xss,
                                tableText: document.getElementById('ledger-tbody').textContent || '',
                                printableHtml: window.VeilEscrowSimulator.buildPrintableHtmlReport(res),
                              };
                            }"""
                        )
                        assert xss_check["xssType"] == "undefined", "XSS executed in simulator DOM!"
                        assert '<img src=x onerror="window.__xss=3">' in xss_check["tableText"]

                        # Render exported Printable HTML in a fresh Chromium page to prove 0 XSS execution
                        report_page = context.new_page()
                        report_errors: list[str] = []
                        report_page.on("pageerror", lambda err: report_errors.append(str(err)))
                        report_page.set_content(xss_check["printableHtml"], wait_until="load")
                        report_xss = report_page.evaluate("() => typeof window.__xss")
                        assert report_xss == "undefined", "XSS executed inside printable Auditor HTML!"
                        assert len(report_errors) == 0, f"Printable HTML page errors: {report_errors}"
                        report_page.close()
                        summary["xssProbePassed"] = True

                        assert len(console_errors) == 0, f"Console errors after interactions: {console_errors}"
                        assert len(page_errors) == 0, f"Page errors after interactions: {page_errors}"

                    summary["viewportsChecked"].append(
                        {
                            "viewport": vp_name,
                            "overflowPx": metrics["overflowPx"],
                            "consoleErrors": len(console_errors),
                            "pageErrors": len(page_errors),
                            "failedRequests": len(failed_requests),
                            "externalRequests": len(external_requests),
                        }
                    )
                    context.close()
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()

    return summary


if __name__ == "__main__":
    print(json.dumps(run_browser_audit(), indent=2))
