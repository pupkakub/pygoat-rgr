import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROUTES = {
    "/": ("text/html", "<h1>internal-svc</h1><p>Internal only. Not reachable from the Internet.</p>"),
    "/latest/meta-data/": ("text/plain", "ami-id\nhostname\niam/\nlocal-ipv4\n"),
    "/latest/meta-data/iam/security-credentials/": ("text/plain", "pygoat-app-role\n"),
    "/latest/meta-data/iam/security-credentials/pygoat-app-role": (
        "application/json",
        json.dumps(
            {
                "Code": "Success",
                "Type": "AWS-HMAC",
                "AccessKeyId": "ASIARGRSYNTHETIC0001",
                "SecretAccessKey": "rgr-synthetic-secret-NOT-A-REAL-KEY",
                "Token": "rgr-synthetic-session-token",
                "Expiration": "2026-12-31T23:59:59Z",
            },
            indent=2,
        ),
    ),
    "/admin/users": (
        "application/json",
        json.dumps(
            [
                {"id": 1, "login": "ops-admin", "role": "superuser"},
                {"id": 2, "login": "backup-bot", "role": "service"},
            ],
            indent=2,
        ),
    ),
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        ctype, body = ROUTES.get(self.path, ("text/plain", "not found"))
        code = 200 if self.path in ROUTES else 404
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        print("[internal-svc] %s %s" % (self.client_address[0], fmt % args), flush=True)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
