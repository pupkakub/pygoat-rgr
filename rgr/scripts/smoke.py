import http.cookiejar
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BASE = "http://localhost:8000"
REPO = Path(__file__).resolve().parents[2]
OUT = REPO / "rgr" / "reports" / sys.argv[1] / "smoke.txt"

jar = http.cookiejar.CookieJar()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)


def fetch(path, data=None):
    req = urllib.request.Request(BASE + path, data=data, headers={"Referer": BASE + "/login/"})
    try:
        with opener.open(req, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", "replace")


_, page = fetch("/login/")
token = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', page).group(1)
status, _ = fetch(
    "/login/",
    urllib.parse.urlencode(
        {"csrfmiddlewaretoken": token, "username": "auditor", "password": "Rgr-Audit-2026!"}
    ).encode(),
)
lines = [f"login -> {status}"]

paths = [""]
for source in ["introduction/urls.py", "pygoat/urls.py"]:
    for match in re.findall(r'path\(\s*"([^"]*)"', (REPO / source).read_text()):
        if "<" not in match and not match.startswith(("accounts/", "admin/", "logout")) and match not in paths:
            paths.append(match)

counts = {}
for p in paths:
    code, _ = fetch("/" + p)
    counts[code] = counts.get(code, 0) + 1
    lines.append(f"{code}  /{p}")

lines.append("total: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text("\n".join(lines) + "\n")
print(lines[0])
print(lines[-1])
print("\n".join(line for line in lines[1:-1] if line.startswith("5")))
