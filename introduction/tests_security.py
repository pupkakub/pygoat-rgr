import datetime
import hashlib
import os
import subprocess
import sys
from datetime import timezone
from hashlib import md5
from pathlib import Path
from unittest import mock

import jwt
from django.conf import settings
from django.contrib.auth.models import User
from django.test import Client, TestCase, override_settings

from introduction.models import CSRF_user_tbl

BASE_DIR = Path(__file__).resolve().parent.parent
LEGACY_JWT_KEY = "csrf_vulneribility"
OLD_SETTINGS_DIGEST = "4889ad31efca8ce85b2636cb23f3de6b3262835c84bbb643ba224c2e057a45ba"
PUBLIC_ADDRINFO = [(2, 1, 6, "", ("93.184.215.14", 443))]


def fake_response(body=b"ok", status=200):
    response = mock.MagicMock()
    response.status_code = status
    response.content = body
    response.headers = {"Content-Type": "text/plain"}
    response.is_redirect = False
    return response


class AuthenticatedTestCase(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("auditor", "auditor@rgr.test", "Rgr-Audit-2026!")
        self.client.force_login(self.user)


class SSRFLab2Tests(AuthenticatedTestCase):
    blocked_urls = [
        "http://127.0.0.1:8000/ssrf_target",
        "http://localhost:8000/",
        "http://[::1]:8000/",
        "http://0.0.0.0:8000/",
        "http://2130706433/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/",
        "http://172.18.0.2:8080/",
        "http://192.168.1.1/",
        "http://internal-svc:8080/latest/meta-data/",
        "http://metadata.internal:8080/",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://example.com/",
        "http://user@127.0.0.1/",
        "not a url",
    ]

    @override_settings(SSRF_ALLOWED_HOSTS=["example.com"])
    def test_internal_and_non_http_targets_are_never_requested(self):
        for url in self.blocked_urls:
            with self.subTest(url=url), mock.patch("requests.get", return_value=fake_response()) as get:
                response = self.client.post("/ssrf_lab2", {"url": url})
                self.assertEqual(response.status_code, 200)
                get.assert_not_called()

    @override_settings(SSRF_ALLOWED_HOSTS=["example.com"])
    def test_host_outside_allowlist_is_rejected(self):
        with mock.patch("socket.getaddrinfo", return_value=PUBLIC_ADDRINFO), mock.patch(
            "requests.get", return_value=fake_response()
        ) as get:
            self.client.post("/ssrf_lab2", {"url": "https://attacker.example.net/"})
            get.assert_not_called()

    @override_settings(SSRF_ALLOWED_HOSTS=["example.com"])
    def test_allowlisted_host_resolving_to_private_ip_is_rejected(self):
        private = [(2, 1, 6, "", ("10.0.0.7", 443))]
        with mock.patch("socket.getaddrinfo", return_value=private), mock.patch(
            "requests.get", return_value=fake_response()
        ) as get:
            self.client.post("/ssrf_lab2", {"url": "https://example.com/"})
            get.assert_not_called()

    @override_settings(SSRF_ALLOWED_HOSTS=["example.com"])
    def test_allowlisted_url_is_fetched_without_redirects_and_with_timeout(self):
        with mock.patch("socket.getaddrinfo", return_value=PUBLIC_ADDRINFO), mock.patch(
            "requests.get", return_value=fake_response(b"hello")
        ) as get:
            response = self.client.post("/ssrf_lab2", {"url": "https://example.com/page"})
            get.assert_called_once()
            kwargs = get.call_args.kwargs
            self.assertIs(kwargs.get("allow_redirects"), False)
            self.assertTrue(0 < kwargs.get("timeout", 0) <= 10)
            self.assertContains(response, "hello")

    @override_settings(SSRF_ALLOWED_HOSTS=["example.com"])
    def test_fetched_content_is_html_escaped(self):
        payload = b"<script>alert(1)</script>"
        with mock.patch("socket.getaddrinfo", return_value=PUBLIC_ADDRINFO), mock.patch(
            "requests.get", return_value=fake_response(payload)
        ):
            response = self.client.post("/ssrf_lab2", {"url": "https://example.com/x"})
            self.assertNotContains(response, payload.decode())
            self.assertContains(response, "&lt;script&gt;alert(1)&lt;/script&gt;")


class SSRFLab1FileReadTests(AuthenticatedTestCase):
    def test_traversal_outside_blog_directory_is_blocked(self):
        for value in [
            "../pygoat/settings.py",
            "templates/Lab/ssrf/blogs/../../../../../pygoat/settings.py",
            "/etc/passwd",
            "../../../../../../etc/passwd",
            "templates/Lab/ssrf/secret.txt",
            "views.py",
        ]:
            with self.subTest(value=value):
                response = self.client.post("/ssrf_lab", {"blog": value})
                body = response.content.decode()
                self.assertNotIn("SECRET_KEY", body)
                self.assertNotIn("root:x:0:0", body)
                self.assertNotIn("def authentication_decorator", body)
                self.assertEqual(response.context["blog"], "No blog found")

    def test_known_blogs_are_still_served(self):
        blog_dir = BASE_DIR / "introduction" / "templates" / "Lab" / "ssrf" / "blogs"
        for n in range(1, 5):
            with self.subTest(blog=n):
                expected = (blog_dir / f"blog{n}.txt").read_text().strip().splitlines()[0]
                response = self.client.post("/ssrf_lab", {"blog": f"templates/Lab/ssrf/blogs/blog{n}.txt"})
                self.assertContains(response, expected)


class CSRFTransferTests(AuthenticatedTestCase):
    def setUp(self):
        super().setUp()
        for name, balance in [("alice", 1000), ("mallory", 0)]:
            CSRF_user_tbl.objects.create(
                username=name, password=md5(f"{name}-rgr-pass".encode()).hexdigest(), balance=balance
            )

    def lab_login(self, client):
        return client.post("/mitre/9/lab/login", {"username": "alice", "password": "alice-rgr-pass"})

    def balances(self):
        return {u.username: u.balance for u in CSRF_user_tbl.objects.all()}

    def test_lab_cookie_is_strict_and_httponly(self):
        response = self.lab_login(self.client)
        cookie = response.cookies["auth_cookiee"]
        self.assertEqual(cookie["samesite"], "Strict")
        self.assertTrue(cookie["httponly"])

    def test_transfer_via_get_does_not_change_state(self):
        self.lab_login(self.client)
        response = self.client.get("/mitre/9/lab/api/mallory/100")
        self.assertEqual(response.status_code, 405)
        self.assertEqual(self.balances(), {"alice": 1000, "mallory": 0})

    def test_transfer_post_without_csrf_token_is_rejected(self):
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.user)
        self.lab_login(self.client)
        strict.cookies["auth_cookiee"] = self.client.cookies["auth_cookiee"].value
        response = strict.post("/mitre/9/lab/api/mallory/100")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.balances(), {"alice": 1000, "mallory": 0})

    def test_legitimate_post_transfer_works(self):
        self.lab_login(self.client)
        response = self.client.post("/mitre/9/lab/api/mallory/100")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.balances(), {"alice": 900, "mallory": 100})

    def test_dashboard_form_uses_post_with_csrf_token(self):
        self.lab_login(self.client)
        response = self.client.get("/mitre/9/lab/transaction")
        self.assertContains(response, 'method="post"')
        self.assertContains(response, "csrfmiddlewaretoken")


class JWTSecretTests(AuthenticatedTestCase):
    def setUp(self):
        super().setUp()
        CSRF_user_tbl.objects.create(username="alice", password="x", balance=1000)
        CSRF_user_tbl.objects.create(username="mallory", password="y", balance=0)

    def token(self, key, **extra):
        now = datetime.datetime.now(timezone.utc)
        payload = {"username": "alice", "iat": now, "exp": now + datetime.timedelta(minutes=5)}
        payload.update(extra)
        return jwt.encode(payload, key, algorithm="HS256")

    def test_signing_key_is_not_the_legacy_hardcoded_value(self):
        key = getattr(settings, "CSRF_LAB_JWT_SECRET", LEGACY_JWT_KEY)
        self.assertNotEqual(key, LEGACY_JWT_KEY)
        self.assertGreaterEqual(len(key), 32)

    def test_token_signed_with_legacy_key_is_rejected(self):
        self.client.cookies["auth_cookiee"] = self.token(LEGACY_JWT_KEY)
        response = self.client.get("/mitre/9/lab/transaction")
        self.assertEqual(response.status_code, 302)
        self.assertNotContains(response, "1000", status_code=302)

    def test_transfer_with_legacy_key_token_does_not_change_state(self):
        self.client.cookies["auth_cookiee"] = self.token(LEGACY_JWT_KEY)
        self.client.post("/mitre/9/lab/api/mallory/100")
        self.client.get("/mitre/9/lab/api/mallory/100")
        self.assertEqual(CSRF_user_tbl.objects.get(username="alice").balance, 1000)

    def test_unsigned_token_is_rejected(self):
        self.client.cookies["auth_cookiee"] = jwt.encode({"username": "alice"}, None, algorithm="none")
        response = self.client.get("/mitre/9/lab/transaction")
        self.assertEqual(response.status_code, 302)


class SSRFTargetIPTrustTests(TestCase):
    def test_spoofed_forwarded_for_header_is_ignored(self):
        response = self.client.get(
            "/ssrf_target", HTTP_X_FORWARDED_FOR="127.0.0.1", REMOTE_ADDR="203.0.113.7"
        )
        self.assertTrue(response.context.get("access_denied", False))

    def test_forwarded_for_chain_is_ignored_for_untrusted_peer(self):
        response = self.client.get(
            "/ssrf_target", HTTP_X_FORWARDED_FOR="127.0.0.1, 203.0.113.7", REMOTE_ADDR="198.51.100.4"
        )
        self.assertTrue(response.context.get("access_denied", False))

    def test_direct_loopback_peer_is_allowed(self):
        response = self.client.get("/ssrf_target", REMOTE_ADDR="127.0.0.1")
        self.assertFalse(response.context.get("access_denied", False))


class SettingsHardeningTests(TestCase):
    def run_settings(self, env, expr):
        clean = {k: v for k, v in os.environ.items() if not k.startswith("DJANGO_")}
        clean.update(env)
        code = f"import pygoat.settings as s; print({expr})"
        return subprocess.run(
            [sys.executable, "-c", code], cwd=str(BASE_DIR), env=clean, capture_output=True, text=True
        )

    def test_secret_key_is_not_the_published_one(self):
        digest = hashlib.sha256(settings.SECRET_KEY.encode()).hexdigest()
        self.assertNotEqual(digest, OLD_SETTINGS_DIGEST)

    def test_settings_refuse_to_load_without_secret_key(self):
        result = self.run_settings({}, "s.SECRET_KEY")
        self.assertNotEqual(result.returncode, 0)

    def test_debug_is_off_by_default(self):
        result = self.run_settings({"DJANGO_SECRET_KEY": "x" * 50}, "s.DEBUG")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "False")

    def test_settings_source_has_no_hardcoded_secret_key(self):
        source = (BASE_DIR / "pygoat" / "settings.py").read_text()
        for line in source.splitlines():
            if line.startswith("SECRET_KEY"):
                self.assertIn("environ", line)
