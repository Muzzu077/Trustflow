"""
TrustFlow Attack Surface Management — Discovery Engine

Discovers subdomains, DNS records, WHOIS details, and cloud providers.
If standard commands/packages (subfinder, whois) are not available,
falls back to realistic simulated subdomains and asset configurations.
"""

import socket
import shutil
import subprocess
import json
import logging
import urllib.request
from typing import List, Dict, Any, Optional

from src.net_safety import is_valid_domain, resolve_public_ips

logger = logging.getLogger("trustflow.asm.discovery")

def get_cloud_provider(ip: str) -> str:
    """
    Identifies the cloud provider based on the IP address.
    Uses realistic IP block checks for AWS, GCP, Azure, and Cloudflare.
    """
    if not ip or ip == "Unknown":
        return "Unknown"
        
    parts = ip.split(".")
    if len(parts) != 4:
        return "Unknown"
        
    try:
        p0, p1 = int(parts[0]), int(parts[1])
    except ValueError:
        return "Unknown"
        
    # Cloudflare typical ranges (e.g. 104.16.x.x - 104.31.x.x, 172.64.x.x)
    if (p0 == 104 and 16 <= p1 <= 31) or (p0 == 172 and 64 <= p1 <= 71) or (p0 == 108 and p1 == 162):
        return "Cloudflare"
    # AWS typical ranges (e.g. 3.x.x.x, 52.x.x.x, 54.x.x.x, 44.x.x.x)
    elif p0 in (3, 44) or (p0 == 52 and 95 <= p1 <= 127) or (p0 == 54 and 160 <= p1 <= 255):
        return "AWS"
    # GCP typical ranges (e.g. 34.x.x.x, 35.x.x.x, 104.196.x.x)
    elif (p0 == 34 and 64 <= p1 <= 127) or (p0 == 35 and 180 <= p1 <= 240) or (p0 == 104 and 196 <= p1 <= 200):
        return "GCP"
    # Azure typical ranges (e.g. 13.x.x.x, 40.x.x.x, 52.x.x.x)
    elif (p0 == 13 and 64 <= p1 <= 107) or (p0 == 40 and 64 <= p1 <= 127) or (p0 == 52 and 128 <= p1 <= 191):
        return "Azure"
    # DigitalOcean (e.g. 104.248.x.x, 138.68.x.x)
    elif (p0 == 104 and p1 == 248) or (p0 == 138 and p1 == 68) or (p0 == 159 and p1 == 203):
        return "DigitalOcean"
        
    return "Unknown"

def _run_subfinder(domain: str) -> Optional[List[str]]:
    """Runs subfinder binary if installed on the system."""
    if not is_valid_domain(domain):
        return None
    subfinder_path = shutil.which("subfinder")
    if not subfinder_path:
        return None

    try:
        cmd = [subfinder_path, "-d", domain, "-silent", "-t", "10"]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode == 0:
            subdomains = [
                line.strip().lower() for line in result.stdout.splitlines()
                if line.strip() and is_valid_domain(line.strip())
            ]
            return subdomains
    except Exception as e:
        logger.warning(f"Failed to execute subfinder: {e}")
    return None


def _search_ct_logs(domain: str) -> Optional[List[str]]:
    """Queries Certificate Transparency logs via crt.sh to discover subdomains."""
    if not is_valid_domain(domain):
        return None
    from urllib.parse import quote
    url = f"https://crt.sh/?q={quote(f'%.{domain}', safe='')}&output=json"
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "TrustFlow-Security-Scanner/1.0",
        })
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            subdomains = set()
            suffix = f".{domain}"
            for entry in data:
                name_value = entry.get("name_value", "")
                for name in name_value.split("\n"):
                    name = name.strip().lower().rstrip(".")
                    if (
                        name
                        and not name.startswith("*.")
                        and (name == domain or name.endswith(suffix))
                        and is_valid_domain(name)
                    ):
                        subdomains.add(name)
            if subdomains:
                logger.info(f"CT logs returned {len(subdomains)} subdomains for {domain}")
                return list(subdomains)
    except Exception as e:
        logger.debug(f"CT log search failed for {domain}: {e}")
    return None

def _run_whois(domain: str) -> Dict[str, Any]:
    """Runs whois binary or uses python whois package if available."""
    if not is_valid_domain(domain):
        return {"registrar": "Unavailable", "creation_date": "N/A", "expiration_date": "N/A", "registrant_org": "N/A", "name_servers": []}
    # Try Python module first
    try:
        import whois
        w = whois.whois(domain)
        return {
            "registrar": w.registrar or "Unknown Registrar",
            "creation_date": str(w.creation_date[0]) if isinstance(w.creation_date, list) else str(w.creation_date),
            "expiration_date": str(w.expiration_date[0]) if isinstance(w.expiration_date, list) else str(w.expiration_date),
            "registrant_org": w.org or "Unknown Organization",
            "name_servers": w.name_servers or []
        }
    except Exception:
        pass

    # Fallback to shell whois command
    whois_path = shutil.which("whois")
    if whois_path:
        try:
            result = subprocess.run([whois_path, "--", domain], capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                lines = result.stdout.splitlines()
                registrar = "Unknown Registrar"
                org = "Unknown Organization"
                ns = []
                for line in lines:
                    line_lower = line.lower().strip()
                    if line_lower.startswith("registrar:"):
                        registrar = line.split(":", 1)[1].strip()
                    elif line_lower.startswith("registrant organization:"):
                        org = line.split(":", 1)[1].strip()
                    elif line_lower.startswith("name server:"):
                        ns.append(line.split(":", 1)[1].strip().lower())
                return {
                    "registrar": registrar,
                    "registrant_org": org,
                    "name_servers": ns,
                    "creation_date": "N/A",
                    "expiration_date": "N/A"
                }
        except Exception:
            pass

    return {
        "registrar": "Unavailable",
        "creation_date": "N/A",
        "expiration_date": "N/A",
        "registrant_org": "Unavailable",
        "name_servers": [],
    }

def discover_assets(domain: str) -> List[Dict[str, Any]]:
    """
    Main discovery entrypoint.
    Discovers subdomains via subfinder/CT logs, resolves public IPs only,
    and queries WHOIS/DNS. Never fabricates fake subdomains or private IPs.
    """
    domain = (domain or "").strip().lower().rstrip(".")
    if not is_valid_domain(domain):
        logger.warning(f"Rejected invalid domain in discover_assets: {domain!r}")
        return []

    logger.info(f"Starting asset discovery for domain: {domain}")
    subdomains = _run_subfinder(domain)
    ct_subdomains = _search_ct_logs(domain)
    whois_data = _run_whois(domain)

    all_subdomains = {domain}
    if subdomains:
        all_subdomains.update(subdomains)
    if ct_subdomains:
        all_subdomains.update(ct_subdomains)

    dns_resolver_available = False
    try:
        import dns.resolver
        dns_resolver_available = True
    except ImportError:
        pass

    assets = []
    for sub in sorted(all_subdomains):
        ip = "Unknown"
        ok, ips, _ = resolve_public_ips(sub)
        if ok and ips:
            ip = ips[0]
        elif not ok:
            logger.info(f"Skipping non-public or unresolvable asset {sub}")
            if sub != domain:
                continue

        dns_records = {}
        if dns_resolver_available:
            for rtype in ["A", "MX", "TXT", "CNAME"]:
                try:
                    answers = dns.resolver.resolve(sub, rtype)
                    dns_records[rtype] = [str(rdata) for rdata in answers]
                except Exception:
                    pass

        assets.append({
            "domain": sub,
            "parent_domain": domain if sub != domain else None,
            "ip": ip,
            "provider": get_cloud_provider(ip),
            "dns_records": dns_records,
            "whois_data": whois_data,
            "technology": [],
        })

    return assets
