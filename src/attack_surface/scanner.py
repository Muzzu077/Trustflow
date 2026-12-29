"""
TrustFlow Attack Surface Management — Scanner Engine

Implements real, passive security scanning engines:
1. Security Header Analyzer   — checks CSP, HSTS, X-Frame-Options, etc.
2. Exposed File Scanner        — probes for .env, .git, backups, API docs
3. DNS Security Analyzer       — validates SPF, DMARC, DKIM records
4. SSL/TLS Analyzer            — checks cert expiry, protocol versions
5. Technology Detection        — fingerprints server, frameworks, CMS
6. Port & Service Scanner      — detects exposed database / admin ports
7. CORS Analyzer               — detects wildcard / reflective origins

All scanning is PASSIVE — no active exploitation, no payload injection.
Every engine has try/except with graceful fallback.  Failures in one
engine never crash the overall scan.
"""

import logging
import re
import socket
import ssl
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.net_safety import validate_outbound_url, is_public_ip, NoRedirectHandler

logger = logging.getLogger("trustflow.asm.scanner")

_SAFE_OPENER = urllib.request.build_opener(NoRedirectHandler())

TIMEOUT = 5  # seconds for all network operations

# ── Helpers ──────────────────────────────────────────────────────────

def _headers_str(d: dict) -> str:
    return "\n".join(f"{k}: {v}" for k, v in d.items())


def _finding(title, severity, cvss, tool, *, cve=None, cwe=None,
             owasp=None, impact=None, remediation=None,
             request_raw=None, response_raw=None, headers_raw=None,
             tool_output=None) -> Dict[str, Any]:
    return {
        "title": title,
        "severity": severity,
        "cvss_score": cvss,
        "cve_id": cve,
        "cwe_id": cwe,
        "owasp_category": owasp,
        "tool_name": tool,
        "impact": impact,
        "remediation": remediation,
        "request_raw": request_raw,
        "response_raw": response_raw,
        "headers_raw": headers_raw,
        "tool_output": tool_output,
    }


def _http_get(url: str, timeout: int = TIMEOUT):
    """SSRF-guarded HTTP GET (no redirect following) returning (status, headers, body)."""
    ok, reason = validate_outbound_url(url)
    if not ok:
        logger.warning(f"SSRF guard blocked GET {url}: {reason}")
        return None, {}, ""
    req = urllib.request.Request(url, headers={
        "User-Agent": "TrustFlow-Security-Scanner/1.0",
    })
    try:
        with _SAFE_OPENER.open(req, timeout=timeout) as resp:
            hdrs = dict(resp.info())
            body = resp.read(8192).decode("utf-8", errors="ignore")
            return resp.status, hdrs, body
    except urllib.error.HTTPError as e:
        hdrs = dict(e.headers) if e.headers else {}
        body = e.read(4096).decode("utf-8", errors="ignore") if hasattr(e, "read") else ""
        return e.code, hdrs, body
    except Exception:
        return None, {}, ""


def _http_head(url: str, timeout: int = TIMEOUT):
    """SSRF-guarded HTTP HEAD (no redirect following) returning (status, headers)."""
    ok, reason = validate_outbound_url(url)
    if not ok:
        logger.warning(f"SSRF guard blocked HEAD {url}: {reason}")
        return None, {}
    req = urllib.request.Request(url, headers={
        "User-Agent": "TrustFlow-Security-Scanner/1.0",
    }, method="HEAD")
    try:
        with _SAFE_OPENER.open(req, timeout=timeout) as resp:
            return resp.status, dict(resp.info())
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers) if e.headers else {}
    except Exception:
        return None, {}


# ── Common port definitions ──────────────────────────────────────────

COMMON_PORTS = {
    22:    "SSH",
    80:    "HTTP",
    443:   "HTTPS",
    8080:  "HTTP-ALT",
    8443:  "HTTPS-ALT",
    3306:  "MySQL",
    5432:  "PostgreSQL",
    27017: "MongoDB",
    6379:  "Redis",
    9200:  "Elasticsearch",
}

# Ports that are dangerous when publicly exposed
DATABASE_PORTS = {3306, 5432, 27017, 6379, 9200}


# ═══════════════════════════════════════════════════════════════════
# 1. SECURITY HEADER ANALYZER
# ═══════════════════════════════════════════════════════════════════

REQUIRED_HEADERS = {
    "Content-Security-Policy": {
        "severity": "Medium", "cvss": 5.4, "cwe": "CWE-693",
        "owasp": "A05:2021-Security Misconfiguration",
        "impact": "Without a Content Security Policy, the site is vulnerable to "
                  "cross-site scripting (XSS) by allowing arbitrary script sources.",
        "fix": "Add a Content-Security-Policy header that restricts script-src, "
               "style-src, and default-src to trusted origins.",
    },
    "Strict-Transport-Security": {
        "severity": "Medium", "cvss": 5.4, "cwe": "CWE-319",
        "owasp": "A05:2021-Security Misconfiguration",
        "impact": "Browsers will not enforce HTTPS, leaving users vulnerable to "
                  "man-in-the-middle downgrade attacks.",
        "fix": "Add Strict-Transport-Security: max-age=63072000; "
               "includeSubDomains; preload",
    },
    "X-Frame-Options": {
        "severity": "Low", "cvss": 3.1, "cwe": "CWE-1021",
        "owasp": "A05:2021-Security Misconfiguration",
        "impact": "The page can be embedded in frames on other sites, enabling "
                  "clickjacking attacks.",
        "fix": "Add X-Frame-Options: DENY or SAMEORIGIN header.",
    },
    "X-Content-Type-Options": {
        "severity": "Low", "cvss": 3.1, "cwe": "CWE-693",
        "owasp": "A05:2021-Security Misconfiguration",
        "impact": "Browsers may MIME-sniff responses, enabling XSS via content "
                  "type confusion.",
        "fix": "Add X-Content-Type-Options: nosniff header.",
    },
    "Referrer-Policy": {
        "severity": "Low", "cvss": 2.6, "cwe": "CWE-200",
        "owasp": "A05:2021-Security Misconfiguration",
        "impact": "Sensitive URL parameters may leak to third-party sites via "
                  "the Referer header.",
        "fix": "Add Referrer-Policy: strict-origin-when-cross-origin or "
               "no-referrer.",
    },
    "Permissions-Policy": {
        "severity": "Low", "cvss": 2.6, "cwe": "CWE-693",
        "owasp": "A05:2021-Security Misconfiguration",
        "impact": "Embedded content may access camera, microphone, geolocation "
                  "or payment APIs without restriction.",
        "fix": "Add a Permissions-Policy header restricting unnecessary browser "
               "features.",
    },
}

# Headers whose mere PRESENCE discloses server information
INFO_DISCLOSURE_HEADERS = {
    "Server": {
        "severity": "Info", "cvss": 0.0, "cwe": "CWE-200",
        "impact": "Server version disclosure helps attackers fingerprint the stack.",
        "fix": "Remove or obfuscate the Server response header.",
    },
    "X-Powered-By": {
        "severity": "Low", "cvss": 2.6, "cwe": "CWE-200",
        "impact": "Framework disclosure (e.g. PHP, Express) helps attackers "
                  "target known vulnerabilities.",
        "fix": "Remove the X-Powered-By header in your framework configuration.",
    },
}


def check_security_headers(domain: str) -> List[Dict[str, Any]]:
    """Fetch HTTP headers from the target and flag missing security headers."""
    findings: List[Dict[str, Any]] = []
    url = f"https://{domain}/"
    status, headers = _http_head(url)
    if status is None:
        # Try HTTP fallback
        url = f"http://{domain}/"
        status, headers = _http_head(url)
    if status is None:
        logger.warning(f"Header check: could not reach {domain}")
        return findings

    headers_lower = {k.lower(): v for k, v in headers.items()}
    raw = _headers_str(headers)

    # Check missing required headers
    for hdr_name, meta in REQUIRED_HEADERS.items():
        if hdr_name.lower() not in headers_lower:
            findings.append(_finding(
                title=f"Missing {hdr_name} Header",
                severity=meta["severity"],
                cvss=meta["cvss"],
                tool="TrustFlow Header Analyzer",
                cwe=meta["cwe"],
                owasp=meta.get("owasp"),
                impact=meta["impact"],
                remediation=meta["fix"],
                request_raw=f"HEAD / HTTP/1.1\nHost: {domain}",
                response_raw=f"HTTP/1.1 {status}\n{raw}",
                headers_raw=raw,
                tool_output=f"Header '{hdr_name}' is not present in the "
                            f"response from {url}",
            ))

    # Check info-disclosing headers
    for hdr_name, meta in INFO_DISCLOSURE_HEADERS.items():
        value = headers_lower.get(hdr_name.lower())
        if value:
            findings.append(_finding(
                title=f"Information Disclosure via {hdr_name} Header",
                severity=meta["severity"],
                cvss=meta["cvss"],
                tool="TrustFlow Header Analyzer",
                cwe=meta["cwe"],
                owasp="A05:2021-Security Misconfiguration",
                impact=meta["impact"],
                remediation=meta["fix"],
                request_raw=f"HEAD / HTTP/1.1\nHost: {domain}",
                headers_raw=raw,
                tool_output=f"{hdr_name}: {value}",
            ))

    return findings


# ═══════════════════════════════════════════════════════════════════
# 2. EXPOSED FILE SCANNER
# ═══════════════════════════════════════════════════════════════════

SENSITIVE_PATHS = [
    # (path, severity, cvss, title, cwe, owasp, impact, remediation)
    ("/.env", "Critical", 9.8,
     "Exposed Environmental Variables (.env)",
     "CWE-538", "A05:2021-Security Misconfiguration",
     "Database credentials, API keys, and secrets may be fully exposed.",
     "Block access to dotfiles in your web server config."),
    ("/.git/config", "Critical", 9.1,
     "Exposed Git Repository Configuration",
     "CWE-538", "A05:2021-Security Misconfiguration",
     "Full source code and commit history can be reconstructed.",
     "Block access to .git/ in your web server configuration."),
    ("/.git/HEAD", "Critical", 9.1,
     "Exposed Git HEAD Reference",
     "CWE-538", "A05:2021-Security Misconfiguration",
     "Confirms a Git repository is publicly accessible for cloning.",
     "Block access to .git/ in your web server configuration."),
    ("/backup.zip", "High", 7.5,
     "Exposed Backup Archive",
     "CWE-530", "A05:2021-Security Misconfiguration",
     "Backup archives may contain source code, configs, and credentials.",
     "Remove backup files from web-accessible directories."),
    ("/wp-config.php", "High", 7.5,
     "Exposed WordPress Configuration",
     "CWE-538", "A05:2021-Security Misconfiguration",
     "WordPress database credentials and auth keys may be exposed.",
     "Ensure PHP files are processed by the server, not served raw."),
    ("/server-status", "Medium", 5.3,
     "Apache Server Status Page Exposed",
     "CWE-200", "A05:2021-Security Misconfiguration",
     "Reveals active connections, request URIs, and server metrics.",
     "Restrict access to server-status with IP-based ACLs."),
    ("/swagger.json", "Medium", 5.3,
     "Exposed API Documentation (Swagger/OpenAPI)",
     "CWE-200", "A05:2021-Security Misconfiguration",
     "Complete API schema may aid attackers in finding attack vectors.",
     "Restrict API documentation to authenticated internal users."),
    ("/graphql", "Medium", 5.3,
     "Exposed GraphQL Endpoint",
     "CWE-200", "A08:2021-Software and Data Integrity Failures",
     "Unrestricted introspection can reveal full data schema.",
     "Disable GraphQL introspection in production."),
    ("/.DS_Store", "Low", 2.6,
     "Exposed macOS Directory Metadata (.DS_Store)",
     "CWE-538", "A05:2021-Security Misconfiguration",
     "May reveal internal directory structure and filenames.",
     "Block access to .DS_Store in web server configuration."),
    ("/.htaccess", "Medium", 5.3,
     "Exposed Apache Configuration (.htaccess)",
     "CWE-538", "A05:2021-Security Misconfiguration",
     "May reveal rewrite rules, authentication configs, and internal paths.",
     "Ensure .htaccess files are not served by the web server."),
]


SECRET_PATTERNS = {
    "AWS Access Key ID": (r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b", "High", 7.5, "CWE-798"),
    "AWS Secret Access Key": (r"\b[A-Za-z0-9/+=]{40}\b", "Critical", 9.8, "CWE-798"),
    "GitHub Personal Access Token": (r"\b(?:ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9]{82})\b", "Critical", 9.8, "CWE-798"),
    "Slack Webhook URL": (r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+", "High", 7.5, "CWE-798"),
    "Google / Firebase API Key": (r"\bAIza[0-9A-Za-z-_]{35}\b", "High", 7.5, "CWE-798"),
    "Stripe API Key": (r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24}\b", "Critical", 9.8, "CWE-798"),
    "OpenAI API Key": (r"\bsk-(?:proj-)?[a-zA-Z0-9_-]{48,72}\b", "Critical", 9.8, "CWE-798"),
    "Private Key": (r"-----BEGIN [A-Z ]+ PRIVATE KEY-----", "Critical", 9.8, "CWE-312"),
    "Database Password String": (r"(?:db_password|password|pass|passwd|secret)\s*=\s*['\"]([^'\"]{8,})['\"]", "High", 7.5, "CWE-798")
}

def scan_secrets(content: str, url: str, path: str, domain: str, headers: dict) -> List[Dict[str, Any]]:
    """Scan content using regex pattern suite to identify exposed secrets."""
    findings = []
    headers_raw = _headers_str(headers)
    for secret_type, (pattern, severity, cvss, cwe) in SECRET_PATTERNS.items():
        matches = re.findall(pattern, content, re.IGNORECASE if "password" in secret_type.lower() else 0)
        if matches:
            # Mask the secret for safety in findings
            masked_matches = []
            for match in matches:
                # If match is a tuple (e.g. from password regex group), take the password value
                match_str = match[0] if isinstance(match, tuple) else match
                if len(match_str) > 8:
                    masked = match_str[:4] + "..." + match_str[-4:]
                else:
                    masked = "..."
                masked_matches.append(masked)

            findings.append(_finding(
                title=f"Exposed Secret Detected: {secret_type}",
                severity=severity,
                cvss=cvss,
                tool="TrustFlow Secret Scanner",
                cwe=cwe,
                owasp="A05:2021-Security Misconfiguration",
                impact=f"Exposures of raw credentials, private keys, or API tokens ({secret_type}) "
                       f"can lead to complete system compromise, data breach, or service hijacking.",
                remediation=f"Immediately revoke and rotate the exposed credentials. "
                            f"Update the configuration at {path} to pull values from environment "
                            f"variables or vault, and block public web access to the file.",
                request_raw=f"GET {path} HTTP/1.1\nHost: {domain}",
                response_raw=f"HTTP/1.1 200 OK\n\n(Exposed content containing {secret_type}: {', '.join(masked_matches)})",
                headers_raw=headers_raw,
                tool_output=f"Detected {len(matches)} instance(s) of {secret_type} at {url}. "
                            f"Identified values: {', '.join(masked_matches)}"
            ))
    return findings

def check_exposed_files(domain: str) -> List[Dict[str, Any]]:
    """Probe common sensitive file paths, check for access, and scan contents for secrets."""
    findings: List[Dict[str, Any]] = []

    for path, severity, cvss, title, cwe, owasp, impact, fix in SENSITIVE_PATHS:
        for scheme in ("https", "http"):
            url = f"{scheme}://{domain}{path}"
            try:
                status, headers, body = _http_get(url, timeout=TIMEOUT)
                if status is None:
                    continue

                body_lower = body.lower().lstrip()
                content_type = {k.lower(): v for k, v in headers.items()}.get("content-type", "").lower()
                is_spa_html = (
                    ("text/html" in content_type or body_lower.startswith(("<!doctype html", "<html")))
                    and not path.endswith((".html", ".htm"))
                    and any(ext in path for ext in (".env", ".git", ".sql", ".bak", ".json", ".yml", ".yaml", ".xml", ".htaccess", ".ini", ".conf"))
                )
                if status == 200 and len(body.strip()) > 10 and not is_spa_html:
                    snippet = body[:500]
                    # Log file exposure finding
                    findings.append(_finding(
                        title=title,
                        severity=severity,
                        cvss=cvss,
                        tool="TrustFlow File Scanner",
                        cwe=cwe, owasp=owasp,
                        impact=impact,
                        remediation=fix,
                        request_raw=f"GET {path} HTTP/1.1\nHost: {domain}",
                        response_raw=f"HTTP/1.1 {status}\n\n{snippet}",
                        headers_raw=_headers_str(headers),
                        tool_output=f"Accessible at {url} — {len(body)} bytes returned",
                    ))
                    
                    # Run deep secret scanner on file contents
                    secret_findings = scan_secrets(body, url, path, domain, headers)
                    findings.extend(secret_findings)
                    break  # found on this scheme, skip the other
                elif status == 403 and ".git" in path:
                    findings.append(_finding(
                        title=f"Git Repository Detected (403 Forbidden)",
                        severity="Medium", cvss=4.3,
                        tool="TrustFlow File Scanner",
                        cwe="CWE-538",
                        owasp="A05:2021-Security Misconfiguration",
                        impact="A .git directory exists but returns 403. Partial exposure or misconfiguration may still leak data.",
                        remediation="Remove the .git directory from the web root entirely.",
                        request_raw=f"GET {path} HTTP/1.1\nHost: {domain}",
                        headers_raw=_headers_str(headers),
                        tool_output=f"403 Forbidden at {url} — .git dir exists",
                    ))
                    break
            except Exception as e:
                logger.debug(f"Exposed file check {url}: {e}")
                continue

    return findings


# ═══════════════════════════════════════════════════════════════════
# 3. DNS SECURITY ANALYZER
# ═══════════════════════════════════════════════════════════════════

def check_dns_security(domain: str) -> List[Dict[str, Any]]:
    """Check SPF, DMARC, and DKIM DNS records."""
    findings: List[Dict[str, Any]] = []

    try:
        import dns.resolver
    except ImportError:
        logger.warning("dnspython not available — skipping DNS security checks")
        return findings

    # Extract base domain (strip subdomains for email-related checks)
    parts = domain.split(".")
    base_domain = ".".join(parts[-2:]) if len(parts) > 2 else domain

    # --- SPF ---
    try:
        txt_records = dns.resolver.resolve(base_domain, "TXT")
        spf_found = False
        for rdata in txt_records:
            txt = rdata.to_text().strip('"')
            if "v=spf1" in txt:
                spf_found = True
                # Check for overly permissive +all
                if "+all" in txt:
                    findings.append(_finding(
                        title="Overly Permissive SPF Record (+all)",
                        severity="High", cvss=7.4,
                        tool="TrustFlow DNS Analyzer",
                        cwe="CWE-183",
                        owasp="A05:2021-Security Misconfiguration",
                        impact="SPF with +all allows any server to send email "
                               "on behalf of this domain, enabling spoofing.",
                        remediation="Change +all to ~all or -all in SPF record.",
                        tool_output=f"SPF record: {txt}",
                    ))
                break
        if not spf_found:
            findings.append(_finding(
                title="Missing SPF Record",
                severity="Medium", cvss=5.3,
                tool="TrustFlow DNS Analyzer",
                cwe="CWE-183",
                owasp="A05:2021-Security Misconfiguration",
                impact="Without SPF, attackers can freely spoof emails from "
                       "this domain for phishing attacks.",
                remediation=f"Add a TXT record for {base_domain} with "
                            f"'v=spf1 include:_spf.google.com ~all' "
                            f"(adjust for your mail provider).",
                tool_output=f"No SPF (v=spf1) record found for {base_domain}",
            ))
    except Exception as e:
        logger.debug(f"SPF check for {base_domain}: {e}")

    # --- DMARC ---
    try:
        dmarc_domain = f"_dmarc.{base_domain}"
        dmarc_records = dns.resolver.resolve(dmarc_domain, "TXT")
        dmarc_found = False
        for rdata in dmarc_records:
            txt = rdata.to_text().strip('"')
            if "v=DMARC1" in txt:
                dmarc_found = True
                if "p=none" in txt:
                    findings.append(_finding(
                        title="DMARC Policy Set to 'none' (Monitor Only)",
                        severity="Low", cvss=3.1,
                        tool="TrustFlow DNS Analyzer",
                        cwe="CWE-183",
                        impact="DMARC is configured but in monitor mode only; "
                               "spoofed emails are not rejected.",
                        remediation="Upgrade DMARC policy from p=none to "
                                    "p=quarantine or p=reject.",
                        tool_output=f"DMARC record: {txt}",
                    ))
                break
        if not dmarc_found:
            findings.append(_finding(
                title="Missing DMARC Record",
                severity="High", cvss=7.4,
                tool="TrustFlow DNS Analyzer",
                cwe="CWE-183",
                owasp="A05:2021-Security Misconfiguration",
                impact="Without DMARC, there is no policy to reject spoofed "
                       "emails, enabling phishing attacks against your domain.",
                remediation=f"Add a TXT record at _dmarc.{base_domain} with "
                            f"'v=DMARC1; p=reject; rua=mailto:dmarc@{base_domain}'",
                tool_output=f"No DMARC record found at {dmarc_domain}",
            ))
    except dns.resolver.NXDOMAIN:
        findings.append(_finding(
            title="Missing DMARC Record",
            severity="High", cvss=7.4,
            tool="TrustFlow DNS Analyzer",
            cwe="CWE-183",
            owasp="A05:2021-Security Misconfiguration",
            impact="Without DMARC, there is no policy to reject spoofed emails.",
            remediation=f"Add a TXT record at _dmarc.{base_domain} with "
                        f"'v=DMARC1; p=reject; rua=mailto:dmarc@{base_domain}'",
            tool_output=f"NXDOMAIN for _dmarc.{base_domain} — no DMARC configured",
        ))
    except Exception as e:
        logger.debug(f"DMARC check for {base_domain}: {e}")

    # --- DKIM (common selectors) ---
    dkim_selectors = ["default", "google", "selector1", "selector2", "k1", "mail"]
    dkim_found = False
    for sel in dkim_selectors:
        try:
            dkim_domain = f"{sel}._domainkey.{base_domain}"
            dns.resolver.resolve(dkim_domain, "TXT")
            dkim_found = True
            break
        except Exception:
            continue

    if not dkim_found:
        findings.append(_finding(
            title="No DKIM Record Found (Common Selectors)",
            severity="Medium", cvss=5.3,
            tool="TrustFlow DNS Analyzer",
            cwe="CWE-345",
            owasp="A05:2021-Security Misconfiguration",
            impact="Without DKIM, email recipients cannot verify that messages "
                   "genuinely originated from your mail servers.",
            remediation="Configure DKIM signing in your mail server and publish "
                        "the public key as a TXT record at "
                        f"<selector>._domainkey.{base_domain}",
            tool_output=f"Checked selectors: {', '.join(dkim_selectors)} — "
                        f"none found for {base_domain}",
        ))

    return findings


# ═══════════════════════════════════════════════════════════════════
# 4. SSL / TLS ANALYZER
# ═══════════════════════════════════════════════════════════════════

def check_ssl_tls(domain: str) -> List[Dict[str, Any]]:
    """Check SSL certificate validity, expiry, and protocol support."""
    findings: List[Dict[str, Any]] = []

    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(TIMEOUT)
            s.connect((domain, 443))
            cert = s.getpeercert()

        # Check expiry
        not_after_str = cert.get("notAfter", "")
        if not_after_str:
            not_after = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
            not_after = not_after.replace(tzinfo=timezone.utc)
            days_left = (not_after - datetime.now(timezone.utc)).days

            if days_left < 0:
                findings.append(_finding(
                    title="SSL Certificate Has Expired",
                    severity="Critical", cvss=9.1,
                    tool="TrustFlow TLS Analyzer",
                    cwe="CWE-295",
                    owasp="A02:2021-Cryptographic Failures",
                    impact="Expired certificates cause browser warnings and "
                           "break trust, and may indicate abandoned infrastructure.",
                    remediation="Renew the SSL certificate immediately.",
                    tool_output=f"Certificate expired {abs(days_left)} days ago "
                                f"(notAfter: {not_after_str})",
                ))
            elif days_left < 30:
                findings.append(_finding(
                    title="SSL Certificate Expiring Soon",
                    severity="High", cvss=7.4,
                    tool="TrustFlow TLS Analyzer",
                    cwe="CWE-295",
                    impact=f"Certificate expires in {days_left} days. An outage "
                           f"is imminent if not renewed.",
                    remediation="Renew the SSL certificate before expiry. "
                                "Consider using automated renewal (e.g. certbot).",
                    tool_output=f"Certificate expires in {days_left} days "
                                f"(notAfter: {not_after_str})",
                ))
            elif days_left < 90:
                findings.append(_finding(
                    title="SSL Certificate Expiring Within 90 Days",
                    severity="Medium", cvss=4.3,
                    tool="TrustFlow TLS Analyzer",
                    cwe="CWE-295",
                    impact=f"Certificate expires in {days_left} days.",
                    remediation="Schedule certificate renewal.",
                    tool_output=f"Certificate expires in {days_left} days "
                                f"(notAfter: {not_after_str})",
                ))

        # Check hostname match
        subject = dict(x[0] for x in cert.get("subject", []))
        san_list = [entry[1] for entry in cert.get("subjectAltName", [])]
        cn = subject.get("commonName", "")
        all_names = [cn] + san_list

        def _match_cert_name(host: str, cert_name: str) -> bool:
            h = host.lower().rstrip(".")
            n = cert_name.lower().rstrip(".")
            if h == n:
                return True
            if n.startswith("*."):
                suffix = n[1:]  # ".example.com"
                return h.endswith(suffix) and h.count(".") == suffix.count(".")
            return False

        hostname_match = any(_match_cert_name(domain, name) for name in all_names)
        if not hostname_match:
            findings.append(_finding(
                title="SSL Certificate Hostname Mismatch",
                severity="High", cvss=7.4,
                tool="TrustFlow TLS Analyzer",
                cwe="CWE-295",
                owasp="A02:2021-Cryptographic Failures",
                impact="The certificate does not match the domain name, "
                       "causing browser warnings and potential MitM risk.",
                remediation=f"Reissue the certificate with {domain} in the "
                            f"Subject Alternative Name (SAN) field.",
                tool_output=f"Domain: {domain}, Cert CN: {cn}, "
                            f"SANs: {', '.join(san_list)}",
            ))

    except ssl.SSLCertVerificationError as e:
        findings.append(_finding(
            title="SSL Certificate Verification Failed",
            severity="High", cvss=7.4,
            tool="TrustFlow TLS Analyzer",
            cwe="CWE-295",
            owasp="A02:2021-Cryptographic Failures",
            impact="The SSL certificate is invalid (self-signed, expired, or "
                   "untrusted CA), breaking encrypted communication.",
            remediation="Use a certificate from a trusted Certificate Authority.",
            tool_output=str(e),
        ))
    except Exception as e:
        logger.debug(f"SSL check for {domain}: {e}")

    return findings


# ═══════════════════════════════════════════════════════════════════
# 5. TECHNOLOGY DETECTION
# ═══════════════════════════════════════════════════════════════════

TECH_SIGNATURES = [
    # (regex_pattern, tech_name, category)
    (r"wp-content|wp-includes|wordpress", "WordPress", "CMS"),
    (r"drupal", "Drupal", "CMS"),
    (r"joomla", "Joomla", "CMS"),
    (r'<meta name="generator" content="([^"]+)"', None, "CMS/Framework"),
    (r"react", "React", "Frontend"),
    (r"angular", "Angular", "Frontend"),
    (r"vue\.js|vuejs|vue\.min", "Vue.js", "Frontend"),
    (r"next\.js|__next|_next/static", "Next.js", "Framework"),
    (r"nuxt", "Nuxt.js", "Framework"),
    (r"jquery", "jQuery", "Library"),
    (r"bootstrap", "Bootstrap", "CSS Framework"),
    (r"tailwindcss|tailwind", "Tailwind CSS", "CSS Framework"),
]


def parse_semver(version_str: str) -> tuple:
    """Safely parse semver string into integer tuple for comparison."""
    try:
        parts = []
        for p in re.split(r'[^0-9]', version_str):
            if p.isdigit():
                parts.append(int(p))
        while len(parts) < 3:
            parts.append(0)
        return tuple(parts[:3])
    except Exception:
        return (0, 0, 0)

CVE_CATALOG = [
    {
        "name": "nginx",
        "pattern": r"nginx/([\d\.]+)",
        "vulns": [
            {
                "max_version": "1.20.0",
                "cve": "CVE-2021-23017",
                "cwe": "CWE-193",
                "cvss": 5.3,
                "severity": "Medium",
                "title": "Nginx Outdated Version: DNS Resolver Off-by-One (CVE-2021-23017)",
                "impact": "An off-by-one error in Nginx DNS resolver module allows for memory corruption and potential denial of service or remote code execution via forged DNS responses.",
                "fix": "Upgrade Nginx to version 1.20.1, 1.21.0 or higher."
            }
        ]
    },
    {
        "name": "apache",
        "pattern": r"apache/([\d\.]+)",
        "vulns": [
            {
                "exact_versions": ["2.4.49", "2.4.50"],
                "cve": "CVE-2021-41773",
                "cwe": "CWE-22",
                "cvss": 7.5,
                "severity": "High",
                "title": "Apache HTTP Server Path Traversal and Remote Code Execution (CVE-2021-41773)",
                "impact": "Unauthenticated path traversal can expose sensitive OS files like /etc/passwd or lead to mod_cgi RCE.",
                "fix": "Update Apache HTTP Server to version 2.4.51 or higher immediately."
            }
        ]
    },
    {
        "name": "php",
        "pattern": r"php/([\d\.]+)",
        "vulns": [
            {
                "max_version": "8.1.28",
                "cve": "CVE-2024-4577",
                "cwe": "CWE-94",
                "cvss": 9.8,
                "severity": "Critical",
                "title": "PHP-CGI CGI Argument Injection Vulnerability (CVE-2024-4577)",
                "impact": "Exploitation of Windows PHP-CGI configuration allows remote attackers to execute arbitrary code.",
                "fix": "Upgrade PHP to latest patch versions (8.1.29, 8.2.20, 8.3.8) or disable PHP-CGI deployment."
            }
        ]
    },
    {
        "name": "wordpress",
        "pattern": r"wordpress/([\d\.]+)",
        "vulns": [
            {
                "max_version": "5.8.2",
                "cve": "CVE-2022-21661",
                "cwe": "CWE-89",
                "cvss": 8.0,
                "severity": "High",
                "title": "WordPress Core SQL Injection (CVE-2022-21661)",
                "impact": "SQL Injection vulnerability in WP_Query class allows authenticated users to execute arbitrary SQL queries.",
                "fix": "Upgrade WordPress installation to version 5.8.3 or higher."
            }
        ]
    },
    {
        "name": "gitlab",
        "pattern": r"gitlab/([\d\.]+)",
        "vulns": [
            {
                "max_version": "13.10.2",
                "cve": "CVE-2021-22205",
                "cwe": "CWE-20",
                "cvss": 10.0,
                "severity": "Critical",
                "title": "GitLab Workhorse Arbitrary File Upload and RCE (CVE-2021-22205)",
                "impact": "DjVu file parsing library validation bypass allows unauthenticated remote command execution.",
                "fix": "Update GitLab instances to patch versions 13.10.3, 13.9.6, or 13.8.8 immediately."
            }
        ]
    }
]

def correlate_cves(techs: List[str], domain: str, headers: dict) -> List[Dict[str, Any]]:
    """Correlate fingerprinted technologies and version strings with known CVEs."""
    findings = []
    headers_raw = _headers_str(headers)

    for tech in techs:
        tech_lower = tech.lower()
        for item in CVE_CATALOG:
            match = re.search(item["pattern"], tech_lower)
            if match:
                version_str = match.group(1)
                version_parsed = parse_semver(version_str)
                
                for vuln in item["vulns"]:
                    is_vulnerable = False
                    if "exact_versions" in vuln:
                        if version_str in vuln["exact_versions"]:
                            is_vulnerable = True
                    elif "max_version" in vuln:
                        max_parsed = parse_semver(vuln["max_version"])
                        if version_parsed <= max_parsed and version_parsed != (0, 0, 0):
                            is_vulnerable = True

                    if is_vulnerable:
                        findings.append(_finding(
                            title=vuln["title"],
                            severity=vuln["severity"],
                            cvss=vuln["cvss"],
                            tool="TrustFlow CVE Correlation Engine",
                            cve=vuln["cve"],
                            cwe=vuln["cwe"],
                            owasp="A06:2021-Vulnerable and Outdated Components",
                            impact=vuln["impact"],
                            remediation=vuln["fix"],
                            request_raw=f"GET / HTTP/1.1\nHost: {domain}",
                            response_raw=f"HTTP/1.1 200 OK\nServer: {tech}",
                            headers_raw=headers_raw,
                            tool_output=f"Technology match: {tech}. Detected vulnerable version {version_str} (<= {vuln.get('max_version', vuln.get('exact_versions'))}). mapped to {vuln['cve']}."
                        ))
    return findings

def detect_technologies(domain: str) -> List[Dict[str, Any]]:
    """Fingerprint server and client-side technologies and correlate known CVEs."""
    findings: List[Dict[str, Any]] = []

    url = f"https://{domain}/"
    status, headers, body = _http_get(url)
    if status is None:
        url = f"http://{domain}/"
        status, headers, body = _http_get(url)
    if status is None:
        return findings

    detected_techs = []
    headers_lower = {k.lower(): v for k, v in headers.items()}

    # Server header
    server = headers_lower.get("server")
    if server:
        detected_techs.append(f"Server: {server}")

    # X-Powered-By
    powered = headers_lower.get("x-powered-by")
    if powered:
        detected_techs.append(f"Framework: {powered}")

    # Body signature matching
    body_lower = body.lower()
    for pattern, tech_name, category in TECH_SIGNATURES:
        match = re.search(pattern, body_lower)
        if match:
            name = tech_name or match.group(1) if match.lastindex else tech_name
            if name and name not in [t.split(": ", 1)[-1] for t in detected_techs]:
                detected_techs.append(f"{category}: {name}")

    if detected_techs:
        findings.append(_finding(
            title="Technology Stack Fingerprint",
            severity="Info", cvss=0.0,
            tool="TrustFlow Tech Detector",
            cwe="CWE-200",
            owasp="A05:2021-Security Misconfiguration",
            impact="Technology disclosure aids attackers in targeting known framework vulnerabilities.",
            remediation="Remove version numbers from Server and X-Powered-By headers where possible.",
            headers_raw=_headers_str(headers),
            tool_output="\n".join(detected_techs),
        ))
        
        # Correlate version metrics to CVE list
        cve_findings = correlate_cves(detected_techs, domain, headers)
        findings.extend(cve_findings)

    return findings


# ═══════════════════════════════════════════════════════════════════
# 6. PORT & SERVICE SCANNER
# ═══════════════════════════════════════════════════════════════════

def detect_http_banner(ip: str, port: int) -> tuple:
    """Attempts to read HTTP banner and headers from a public IP port."""
    if not is_public_ip(ip):
        return None, None
    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{ip}:{port}/"
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "TrustFlow-Security-Scanner/1.0"},
            method="HEAD",
        )
        with _SAFE_OPENER.open(req, timeout=3.0) as response:
            headers = dict(response.info())
            server = headers.get("Server") or headers.get("server")
            return server, headers
    except Exception:
        try:
            with socket.create_connection((ip, port), timeout=2.0) as sock:
                sock.sendall(b"GET / HTTP/1.1\r\nHost: " + ip.encode("ascii", errors="ignore") + b"\r\n\r\n")
                banner = sock.recv(1024).decode("utf-8", errors="ignore")
                for line in banner.splitlines():
                    if line.lower().startswith("server:"):
                        return line.split(":", 1)[1].strip(), {}
        except Exception:
            pass
    return None, None


def run_port_scan(ip: str) -> List[Dict[str, Any]]:
    """Lightweight port scan on a verified public target IP only."""
    open_ports = []
    if not ip or ip == "Unknown" or not is_public_ip(ip):
        return open_ports

    for port, service in COMMON_PORTS.items():
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(1.0)
                result = sock.connect_ex((ip, port))
                if result == 0:
                    banner, headers = detect_http_banner(ip, port)
                    open_ports.append({
                        "port": port,
                        "service": service,
                        "banner": banner or "Unknown",
                        "headers": headers or {},
                    })
        except Exception:
            pass
    return open_ports


def check_open_ports(domain: str, ip: str) -> List[Dict[str, Any]]:
    """Convert port scan results into security findings."""
    findings: List[Dict[str, Any]] = []
    open_ports = run_port_scan(ip)

    for port_info in open_ports:
        port = port_info["port"]
        service = port_info["service"]
        banner = port_info["banner"]

        if port in DATABASE_PORTS:
            findings.append(_finding(
                title=f"Database Port Exposed: {port}/{service}",
                severity="High", cvss=8.6,
                tool="TrustFlow Port Scanner",
                cwe="CWE-200",
                owasp="A05:2021-Security Misconfiguration",
                impact=f"{service} port {port} is publicly accessible. "
                       f"Attackers can attempt authentication brute-force "
                       f"or exploit database-specific vulnerabilities.",
                remediation=f"Restrict {service} (port {port}) access to "
                            f"internal networks using firewall rules.",
                tool_output=f"Port {port}/{service} open on {ip} — "
                            f"Banner: {banner}",
            ))
        elif port == 22:
            findings.append(_finding(
                title="SSH Service Exposed",
                severity="Info", cvss=0.0,
                tool="TrustFlow Port Scanner",
                cwe="CWE-200",
                impact="SSH is publicly accessible. Ensure key-based auth "
                       "is enforced and password login is disabled.",
                remediation="Restrict SSH to VPN or bastion host. Disable "
                            "password authentication.",
                tool_output=f"Port 22/SSH open on {ip} — Banner: {banner}",
            ))
        elif port in (8080, 8443):
            findings.append(_finding(
                title=f"Non-Standard Web Port Exposed: {port}",
                severity="Low", cvss=2.6,
                tool="TrustFlow Port Scanner",
                cwe="CWE-200",
                impact=f"Port {port} may expose development or admin "
                       f"interfaces not intended for public access.",
                remediation=f"Verify that port {port} serves intended content. "
                            f"Consider routing through standard ports via "
                            f"a reverse proxy.",
                tool_output=f"Port {port}/{service} open on {ip} — "
                            f"Banner: {banner}",
            ))

    return findings


# ═══════════════════════════════════════════════════════════════════
# 7. CORS ANALYZER
# ═══════════════════════════════════════════════════════════════════

def check_cors(domain: str) -> List[Dict[str, Any]]:
    """Check for overly permissive CORS configurations."""
    findings: List[Dict[str, Any]] = []

    test_origin = "https://evil-attacker.com"
    url = f"https://{domain}/"

    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "TrustFlow-Security-Scanner/1.0",
            "Origin": test_origin,
        }, method="GET")
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            acao = resp.headers.get("Access-Control-Allow-Origin", "")

            if acao == "*":
                findings.append(_finding(
                    title="CORS Wildcard Origin Allowed",
                    severity="Medium", cvss=5.4,
                    tool="TrustFlow CORS Analyzer",
                    cwe="CWE-942",
                    owasp="A05:2021-Security Misconfiguration",
                    impact="Any website can make cross-origin requests to this "
                           "domain, potentially accessing sensitive data.",
                    remediation="Restrict Access-Control-Allow-Origin to "
                                "specific trusted origins.",
                    request_raw=f"GET / HTTP/1.1\nHost: {domain}\n"
                                f"Origin: {test_origin}",
                    headers_raw=_headers_str(dict(resp.headers)),
                    tool_output=f"Access-Control-Allow-Origin: *",
                ))
            elif acao == test_origin:
                findings.append(_finding(
                    title="CORS Reflects Arbitrary Origin",
                    severity="High", cvss=7.4,
                    tool="TrustFlow CORS Analyzer",
                    cwe="CWE-942",
                    owasp="A05:2021-Security Misconfiguration",
                    impact="The server reflects any Origin header, allowing "
                           "any website to make authenticated cross-origin "
                           "requests and steal user data.",
                    remediation="Validate the Origin header against a strict "
                                "allowlist instead of reflecting it.",
                    request_raw=f"GET / HTTP/1.1\nHost: {domain}\n"
                                f"Origin: {test_origin}",
                    headers_raw=_headers_str(dict(resp.headers)),
                    tool_output=f"Server reflected attacker origin: {acao}",
                ))
    except Exception as e:
        logger.debug(f"CORS check for {domain}: {e}")

    return findings


# ═══════════════════════════════════════════════════════════════════
# 8. API SECURITY SCANNER
# ═══════════════════════════════════════════════════════════════════

def check_api_security(domain: str) -> List[Dict[str, Any]]:
    """Scan for API vulnerabilities, authorization issues, and missing rate-limiting protections."""
    findings = []
    
    # 1. Rate Limiting Check
    # Send rapid HEAD requests to check for RateLimit headers
    url = f"https://{domain}/"
    rate_headers_found = False
    headers_captured = {}
    
    for _ in range(3):
        status, headers = _http_head(url)
        if headers:
            headers_captured = headers
            # Check common rate limiting header conventions
            for k in headers.keys():
                k_lower = k.lower()
                if "ratelimit" in k_lower or "retry-after" in k_lower:
                    rate_headers_found = True
                    break
        if rate_headers_found:
            break

    if status is not None and not rate_headers_found:
        findings.append(_finding(
            title="Missing API Rate Limiting Protections",
            severity="Low",
            cvss=3.3,
            tool="TrustFlow API Security Scanner",
            cwe="CWE-770",
            owasp="A05:2021-Security Misconfiguration",
            impact="An attacker can launch denial-of-service (DoS) attacks or brute-force API requests due to missing rate limiting limits.",
            remediation="Configure a rate-limiting policy on your reverse proxy (e.g. Nginx limit_req) or application layer (e.g. slowapi / express-rate-limit).",
            request_raw=f"HEAD / HTTP/1.1\nHost: {domain}",
            headers_raw=_headers_str(headers_captured),
            tool_output="No RateLimit-Limit, X-RateLimit-Limit, or Retry-After headers detected after successive requests."
        ))

    # 2. Authorization Probing on Common Routes
    api_probe_paths = [
        ("/api/v1/users", "CWE-306", "A01:2021-Broken Access Control"),
        ("/api/admin", "CWE-306", "A01:2021-Broken Access Control"),
        ("/api/v1/settings", "CWE-306", "A01:2021-Broken Access Control")
    ]
    
    for path, cwe, owasp in api_probe_paths:
        probe_url = f"https://{domain}{path}"
        try:
            status, headers, body = _http_get(probe_url, timeout=TIMEOUT)
            if status == 200:
                findings.append(_finding(
                    title=f"Missing Authentication on Sensitive API: {path}",
                    severity="High",
                    cvss=7.5,
                    tool="TrustFlow API Security Scanner",
                    cwe=cwe,
                    owasp=owasp,
                    impact=f"Sensitive endpoint {path} is accessible without authentication, exposing internal schema or administrative details.",
                    remediation=f"Ensure authentication middleware (JWT check, API token validator) is enforced on all routes matching /api/*.",
                    request_raw=f"GET {path} HTTP/1.1\nHost: {domain}",
                    response_raw=f"HTTP/1.1 200 OK\n\n{body[:200]}",
                    headers_raw=_headers_str(headers),
                    tool_output=f"Successfully accessed unauthorized sensitive path {probe_url} returning 200 OK status."
                ))
        except Exception:
            continue

    return findings


# ═══════════════════════════════════════════════════════════════════
# MAIN SCANNER ENTRYPOINT
# ═══════════════════════════════════════════════════════════════════

def run_scanner(domain: str, ip: str) -> List[Dict[str, Any]]:
    """
    Main scanner entrypoint — runs all scanning engines and merges findings.
    Each engine is isolated: failures in one never block others.
    """
    logger.info(f"Starting full scan of {domain} ({ip})")
    all_findings: List[Dict[str, Any]] = []

    engines = [
        ("Security Headers", lambda: check_security_headers(domain)),
        ("Exposed Files", lambda: check_exposed_files(domain)),
        ("DNS Security", lambda: check_dns_security(domain)),
        ("SSL/TLS", lambda: check_ssl_tls(domain)),
        ("Technology Detection", lambda: detect_technologies(domain)),
        ("Port Scan", lambda: check_open_ports(domain, ip)),
        ("CORS", lambda: check_cors(domain)),
        ("API Security", lambda: check_api_security(domain)),
    ]

    for engine_name, engine_fn in engines:
        try:
            results = engine_fn()
            if results:
                logger.info(f"  [{engine_name}] found {len(results)} finding(s)")
                all_findings.extend(results)
            else:
                logger.info(f"  [{engine_name}] clean")
        except Exception as e:
            logger.error(f"  [{engine_name}] engine failed: {e}", exc_info=True)

    logger.info(f"Scan complete for {domain}: {len(all_findings)} total findings")
    return all_findings
