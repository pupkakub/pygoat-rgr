import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

PHASE = sys.argv[1]
BASE = "http://localhost:8000"
OUT = Path("/out")
OUT.mkdir(parents=True, exist_ok=True)
PAD = 18
MIN_W = 560


def clip_for(page, selectors):
    boxes = []
    for sel in selectors:
        loc = page.locator(sel)
        if loc.count():
            box = loc.first.bounding_box()
            if box:
                boxes.append(box)
    x0 = min(b["x"] for b in boxes)
    y0 = min(b["y"] for b in boxes)
    x1 = max(b["x"] + b["width"] for b in boxes)
    y1 = max(b["y"] + b["height"] for b in boxes)
    if x1 - x0 < MIN_W:
        cx = (x0 + x1) / 2
        x0, x1 = cx - MIN_W / 2, cx + MIN_W / 2
    return {"x": max(0, x0 - PAD), "y": max(0, y0 - PAD), "width": x1 - x0 + 2 * PAD, "height": y1 - y0 + 2 * PAD}


def shot(page, name, selectors=None, clip=None):
    page.wait_for_timeout(400)
    page.screenshot(path=str(OUT / f"focus_{PHASE}_{name}.png"), clip=clip or clip_for(page, selectors))


def status_banner(page, text):
    page.evaluate(
        "t => { const d = document.createElement('div'); d.id = 'rgr-status'; d.textContent = t;"
        "d.style.cssText = 'margin:0 0 12px 0;padding:8px 14px;background:#222;color:#fff;font:16px monospace;"
        "border-radius:4px;display:inline-block';"
        "const host = document.querySelector('.box') ? document.querySelector('.box').parentElement : document.body;"
        "host.insertBefore(d, host.firstChild); }",
        text,
    )


with sync_playwright() as p:
    browser = p.chromium.launch()
    context = browser.new_context(viewport={"width": 1280, "height": 760}, device_scale_factor=3)
    page = context.new_page()
    page.goto(f"{BASE}/login/")
    page.fill("input[name=username]", "auditor")
    page.fill("input[name=password]", "Rgr-Audit-2026!")
    page.click("form:has(input[name=username]) button[type=submit]")
    page.wait_for_load_state("networkidle")

    page.goto(f"{BASE}/ssrf_lab2")
    page.fill("#url", "http://internal-svc:8080/latest/meta-data/")
    page.click("form:has(#url) button[type=submit]")
    page.wait_for_load_state("networkidle")
    shot(page, "02_ssrf_lab2", ["div:has(> form:has(#url))"])

    page.goto(f"{BASE}/ssrf_lab")
    page.evaluate("document.querySelector('input[name=blog]').value = 'templates/Lab/ssrf/secret.txt'")
    page.locator("form:has(input[name=blog])").first.locator("button").click()
    page.wait_for_load_state("networkidle")
    shot(page, "03_ssrf_lab1", ["div:has(> div > form:has(input[name=blog]))"])

    spoof = context.new_page()
    spoof.set_extra_http_headers({"X-Forwarded-For": "127.0.0.1"})
    spoof.goto(f"{BASE}/ssrf_target")
    shot(spoof, "04_ssrf_target", ["div:has(> h1), div:has(> h2)"])
    spoof.close()

    page.goto(f"{BASE}/mitre/9/lab/login")
    page.fill("input[name=username]", "alice")
    page.fill("input[name=password]", "alice-rgr-pass")
    page.click("form:has(input[name=username]) button[type=submit]")
    page.wait_for_load_state("networkidle")
    response = page.goto(f"{BASE}/mitre/9/lab/api/mallory/100")
    page.wait_for_load_state("networkidle")
    final = page.url.replace(BASE, "")
    status_banner(page, f"GET /mitre/9/lab/api/mallory/100 → HTTP {response.status}, URL: {final}")
    if page.locator(".box").count():
        shot(page, "06_csrf_get_transfer", ["#rgr-status", ".box"])
    else:
        shot(page, "06_csrf_get_transfer", ["#rgr-status"])

    page.goto(f"{BASE}/rgr-missing-page")
    shot(page, "07_404_debug", clip={"x": 0, "y": 0, "width": 620, "height": 300})
    browser.close()
