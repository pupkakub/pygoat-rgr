import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

PHASE = sys.argv[1]
BASE = "http://localhost:8000"
OUT = Path("/out")
OUT.mkdir(parents=True, exist_ok=True)


def shot(page, name):
    page.wait_for_timeout(400)
    page.screenshot(path=str(OUT / f"{PHASE}_{name}.png"))


def login(page):
    page.goto(f"{BASE}/login/")
    page.fill("input[name=username]", "auditor")
    page.fill("input[name=password]", "Rgr-Audit-2026!")
    page.click("form:has(input[name=username]) button[type=submit]")
    page.wait_for_load_state("networkidle")


with sync_playwright() as p:
    browser = p.chromium.launch()
    context = browser.new_context(viewport={"width": 1366, "height": 768}, device_scale_factor=2)
    page = context.new_page()

    login(page)
    shot(page, "01_home")

    page.goto(f"{BASE}/ssrf_lab2")
    page.fill("#url", "http://internal-svc:8080/latest/meta-data/")
    page.click("form:has(#url) button[type=submit]")
    page.wait_for_load_state("networkidle")
    shot(page, "02_ssrf_lab2")

    page.goto(f"{BASE}/ssrf_lab")
    page.evaluate(
        "document.querySelector('input[name=blog]').value = 'templates/Lab/ssrf/secret.txt'"
    )
    page.locator("form:has(input[name=blog])").first.locator("button").click()
    page.wait_for_load_state("networkidle")
    shot(page, "03_ssrf_lab1")

    spoof = context.new_page()
    spoof.set_extra_http_headers({"X-Forwarded-For": "127.0.0.1"})
    spoof.goto(f"{BASE}/ssrf_target")
    shot(spoof, "04_ssrf_target")
    spoof.close()

    page.goto(f"{BASE}/mitre/9/lab/login")
    page.fill("input[name=username]", "alice")
    page.fill("input[name=password]", "alice-rgr-pass")
    page.click("form:has(input[name=username]) button[type=submit]")
    page.wait_for_load_state("networkidle")
    shot(page, "05_csrf_dashboard")

    response = page.goto(f"{BASE}/mitre/9/lab/api/mallory/100")
    page.wait_for_load_state("networkidle")
    page.evaluate(
        "s => { const d = document.createElement('div');"
        "d.textContent = s;"
        "d.style.cssText = 'position:fixed;left:0;right:0;bottom:0;padding:10px 16px;"
        "background:#222;color:#fff;font:16px monospace;z-index:99999';"
        "document.body.appendChild(d); }",
        f"GET /mitre/9/lab/api/mallory/100  ->  HTTP {response.status} (final URL: {page.url.replace(BASE, '')})",
    )
    shot(page, "06_csrf_get_transfer")

    page.goto(f"{BASE}/rgr-missing-page")
    shot(page, "07_404_debug")

    browser.close()
