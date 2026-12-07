import ipaddress
import os
import socket
from urllib.parse import urlsplit

from django.conf import settings

ALLOWED_URL_SCHEMES = {"http", "https"}
OUTBOUND_TIMEOUT_SECONDS = 5
OUTBOUND_MAX_BYTES = 64 * 1024

SSRF_BLOG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates", "Lab", "ssrf", "blogs")
SSRF_BLOGS = {
    f"templates/Lab/ssrf/blogs/blog{n}.txt": f"blog{n}.txt" for n in range(1, 5)
}


class UnsafeURLError(ValueError):
    pass


def _is_public_address(address):
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def validate_outbound_url(raw_url):
    try:
        parts = urlsplit((raw_url or "").strip())
        port = parts.port
    except ValueError as exc:
        raise UnsafeURLError("malformed URL") from exc
    if parts.scheme.lower() not in ALLOWED_URL_SCHEMES:
        raise UnsafeURLError("scheme is not allowed")
    if parts.username is not None or parts.password is not None:
        raise UnsafeURLError("credentials in URL are not allowed")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise UnsafeURLError("host is missing")
    allowed = {h.lower() for h in getattr(settings, "SSRF_ALLOWED_HOSTS", [])}
    if host not in allowed:
        raise UnsafeURLError("host is not in the allowlist")
    try:
        infos = socket.getaddrinfo(host, port or (443 if parts.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise UnsafeURLError("host cannot be resolved") from exc
    addresses = {info[4][0] for info in infos}
    if not addresses or not all(_is_public_address(a) for a in addresses):
        raise UnsafeURLError("host resolves to a non-public address")
    return parts.geturl()


def read_ssrf_blog(name):
    filename = SSRF_BLOGS.get(name)
    if filename is None:
        return None
    path = os.path.realpath(os.path.join(SSRF_BLOG_DIR, filename))
    if os.path.commonpath([path, os.path.realpath(SSRF_BLOG_DIR)]) != os.path.realpath(SSRF_BLOG_DIR):
        return None
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def client_ip(request):
    remote = request.META.get("REMOTE_ADDR", "")
    trusted = set(getattr(settings, "TRUSTED_PROXIES", []))
    if remote not in trusted:
        return remote
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    chain = [hop.strip() for hop in forwarded.split(",") if hop.strip()]
    for hop in reversed(chain):
        if hop not in trusted:
            return hop
    return remote
