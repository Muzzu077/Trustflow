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
    subfinder_path = shutil.which("subfinder")
    if not subfinder_path:
        return None
        
    try:
        cmd = [subfinder_path, "-d", domain, "-silent", "-t", "10"]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode == 0:
            subdomains = [line.strip() for line in result.stdout.splitlines() if line.strip()]
            return subdomains
    except Exception as e:
        logger.warning(f"Failed to execute subfinder: {e}")
    return None


def _search_ct_logs(domain: str) -> Optional[List[str]]:
    """
    Queries Certificate Transparency logs via crt.sh to discover subdomains
    that have had SSL certificates issued.
    """
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "TrustFlow-Security-Scanner/1.0",
        })
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            subdomains = set()
            for entry in data:
                name_value = entry.get("name_value", "")
                for name in name_value.split("\n"):
                    name = name.strip().lower()
                    # Skip wildcards and empty entries
                    if name and not name.startswith("*.") and domain in name:
                        subdomains.add(name)
            if subdomains:
                logger.info(f"CT logs returned {len(subdomains)} subdomains for {domain}")
                return list(subdomains)
    except Exception as e:
        logger.debug(f"CT log search failed for {domain}: {e}")
    return None

def _run_whois(domain: str) -> Dict[str, Any]:
    """Runs whois binary or uses python whois package if available."""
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
    except ImportError:
        pass
        
    # Fallback to shell whois command
    whois_path = shutil.which("whois")
    if whois_path:
        try:
            result = subprocess.run([whois_path, domain], capture_output=True, text=True, timeout=10)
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
            
    # Mock fallback for whois
    return {
        "registrar": "NameCheap, Inc.",
        "creation_date": "2020-04-12 11:32:00",
        "expiration_date": "2027-04-12 11:32:00",
        "registrant_org": f"Privacy Protected ({domain})",
        "name_servers": [f"ns1.{domain}", f"ns2.{domain}"]
    }

def discover_assets(domain: str) -> List[Dict[str, Any]]:
    """
    Main discovery entrypoint.
    Discovers subdomains, maps IPs, queries WHOIS/DNS, and identifies cloud providers.
    
    If external discovery utilities are missing, falls back to simulated asset discovery.
    """
    logger.info(f"Starting asset discovery for domain: {domain}")
    
    subdomains = _run_subfinder(domain)
    ct_subdomains = _search_ct_logs(domain)
    whois_data = _run_whois(domain)
    
    # Merge subfinder + CT log results
    all_subdomains = set()
    if subdomains:
        all_subdomains.update(subdomains)
    if ct_subdomains:
        all_subdomains.update(ct_subdomains)
    # Always include the root domain itself
    all_subdomains.add(domain)
    
    # DNS Resolver fallback
    dns_resolver_available = False
    try:
        import dns.resolver
        dns_resolver_available = True
    except ImportError:
        pass
        
    assets = []
    
    if len(all_subdomains) > 1:  # More than just the root domain
        # Real discovery flow
        logger.info(f"Discovered {len(all_subdomains)} subdomains (subfinder + CT logs)")
        for sub in all_subdomains:
            # Resolve IP
            ip = "Unknown"
            try:
                ip = socket.gethostbyname(sub)
            except socket.gaierror:
                pass
                
            # Get DNS records
            dns_records = {}
            if dns_resolver_available:
                for rtype in ["A", "MX", "TXT", "CNAME"]:
                    try:
                        answers = dns.resolver.resolve(sub, rtype)
                        dns_records[rtype] = [str(rdata) for rdata in answers]
                    except Exception:
                        pass
            
            provider = get_cloud_provider(ip)
            assets.append({
                "domain": sub,
                "parent_domain": domain if sub != domain else None,
                "ip": ip,
                "provider": provider,
                "dns_records": dns_records,
                "whois_data": whois_data,
                "technology": []  # Tech fingerprinting is handled in scanning phase
            })
    else:
        # Simulation Fallback Flow
        logger.info("Subfinder not found or failed. Falling back to simulated subdomain discovery.")
        # Generate rich simulated subdomains
        simulated_subs = [
            (domain, "104.244.42.1", "Cloudflare", ["Nginx", "React"]),
            (f"dev.{domain}", "34.120.54.10", "GCP", ["Node.js", "Express", "Docker"]),
            (f"admin.{domain}", "54.180.22.45", "AWS", ["Apache Tomcat", "Java", "MySQL"]),
            (f"api.{domain}", "52.112.98.12", "Azure", ["Python", "FastAPI", "PostgreSQL", "Docker"]),
            (f"staging.{domain}", "34.120.54.11", "GCP", ["Node.js", "Express", "Docker"]),
            (f"vpn.{domain}", "192.168.1.1", "Unknown", ["OpenVPN"]),
            (f"portal.{domain}", "104.244.42.5", "Cloudflare", ["Nginx", "VueJS"]),
            (f"mail.{domain}", "172.67.12.19", "Cloudflare", ["Microsoft Exchange"]),
            (f"jenkins.{domain}", "54.180.22.46", "AWS", ["Jenkins", "Java"]),
            (f"git.{domain}", "138.68.99.10", "DigitalOcean", ["GitLab", "Ruby on Rails"])
        ]
        
        for sub, ip, provider, tech in simulated_subs:
            dns_records = {
                "A": [ip],
                "MX": [f"mail.{domain}"] if sub == domain else [],
                "TXT": ["v=spf1 include:_spf.google.com ~all"] if sub == domain else []
            }
            assets.append({
                "domain": sub,
                "parent_domain": domain if sub != domain else None,
                "ip": ip,
                "provider": provider,
                "dns_records": dns_records,
                "whois_data": whois_data,
                "technology": tech
            })
            
    return assets
