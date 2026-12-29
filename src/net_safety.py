"""
Shared network safety utilities: domain validation & SSRF protection.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse
import urllib.request

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)


def is_valid_domain(domain: str) -> bool:
    """Validate a public FQDN strictly (prevents option injection & URL injection)."""
    if not domain or not isinstance(domain, str):
        return False
    d = domain.strip().lower().rstrip(".")
    if d.startswith("-") or ".." in d or "/" in d or ":" in d or "@" in d:
        return False
    if d in ("localhost", "localhost.localdomain"):
        return False
    return bool(_DOMAIN_RE.match(d))


def is_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable public IP address."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def resolve_public_ips(host: str) -> tuple[bool, list[str], str]:
    """Resolve hostname and verify ALL resolved addresses are public."""
    if not host:
        return False, [], "missing host"
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False, [], f"unresolvable host: {host}"
    except Exception as exc:
        return False, [], f"resolution failed: {exc}"

    ips: list[str] = []
    for info in infos:
        ip_str = info[4][0]
        if not is_public_ip(ip_str):
            return False, [], f"blocked non-public address: {ip_str}"
        if ip_str not in ips:
            ips.append(ip_str)

    if not ips:
        return False, [], f"no addresses resolved for {host}"
    return True, ips, "ok"


def validate_outbound_url(url: str, *, require_https: bool = False) -> tuple[bool, str]:
    """Validate an outbound URL against SSRF (scheme + DNS public-IP check)."""
    if not url or not isinstance(url, str):
        return False, "missing url"
    try:
        parsed = urlparse(url.strip())
    except Exception:
        return False, "invalid url"

    allowed_schemes = ("https",) if require_https else ("http", "https")
    if parsed.scheme.lower() not in allowed_schemes:
        return False, f"blocked scheme: {parsed.scheme or 'none'}"
    if parsed.username or parsed.password:
        return False, "embedded credentials in URL are not allowed"

    host = parsed.hostname
    if not host:
        return False, "missing host"

    ok, _, reason = resolve_public_ips(host)
    return ok, reason


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent urllib from following HTTP redirects into internal networks."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
