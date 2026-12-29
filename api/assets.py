"""
TrustFlow API — IT Assets, Vulnerability Management & Attack Graph Router
"""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile, File

import src.database as _db_mod
from src.database import User
from src.auth import get_current_user, require_admin
from api.schemas import AssetCreateRequest
from api.helpers import (
    serialize_asset, serialize_vulnerability, _tenant_args
)
from src.attack_graph import build_attack_graph, get_attack_chains
from src.vulnerability_parser import parse_nessus_xml, parse_nmap_xml

router = APIRouter(tags=["Assets & Vulnerabilities"])

MAX_XML_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB


def _get_db():
    import api.main as _main_mod
    return getattr(_main_mod, "db", _db_mod.db)


# ─── IT Asset Inventory ───────────────────────────────────────────────────────

@router.get("/assets")
@router.get("/v1/assets")
def get_assets(current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    assets = db.fetch_assets(**ta)
    return {"data": [serialize_asset(a) for a in assets]}


@router.post("/assets")
@router.post("/v1/assets")
def create_asset(body: AssetCreateRequest, current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    asset = db.insert_asset(
        hostname=body.hostname,
        ip_address=body.ip_address,
        owner=body.owner or "Unknown",
        environment=body.environment or "Production",
        criticality=body.criticality or "Medium",
        asset_type=body.asset_type or "server",
        tags=body.tags or "",
        tenant_id=ta["tenant_id"]
    )
    db.log_audit(current_user.email, "asset_create", detail=f"Created asset {asset.hostname} ({asset.ip_address})", tenant_id=current_user.id)
    return serialize_asset(asset)


# ─── Vulnerabilities ─────────────────────────────────────────────────────────

@router.get("/vulnerabilities")
@router.get("/v1/vulnerabilities")
def get_vulnerabilities(
    asset_id: Optional[int] = Query(None),
    severity: Optional[str] = Query(None),
    current_user: User = Depends(get_current_user)
):
    db = _get_db()
    ta = _tenant_args(current_user)
    vulns = db.fetch_vulnerabilities(asset_id=asset_id, severity=severity, **ta)
    return {"data": [serialize_vulnerability(v) for v in vulns]}


@router.post("/vulnerabilities/import")
@router.post("/v1/vulnerabilities/import")
def import_vulnerabilities(file: UploadFile = File(...), current_user: User = Depends(get_current_user)):
    db = _get_db()
    filename = file.filename or ""
    content = file.file.read(MAX_XML_UPLOAD_BYTES + 1)
    if len(content) > MAX_XML_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Upload too large (max 5 MB)")
    content_str = content.decode("utf-8", errors="ignore")

    ta = _tenant_args(current_user)
    if "NessusClientData_v2" in content_str:
        parsed_vulns = parse_nessus_xml(content_str)
        assets = db.fetch_assets(**ta)
        ip_to_asset = {a.ip_address: a.id for a in assets}
        imported_count = 0
        for item in parsed_vulns:
            target_ip = item.get("ip_address") or item.get("target_ip")
            if not target_ip:
                continue
            if target_ip not in ip_to_asset:
                new_asset = db.insert_asset(
                    hostname=f"host-{target_ip.replace('.', '-')}",
                    ip_address=target_ip,
                    owner="Auto-Imported",
                    environment="Production",
                    criticality="Medium",
                    tenant_id=ta["tenant_id"]
                )
                ip_to_asset[target_ip] = new_asset.id
            db.insert_vulnerability(
                asset_id=ip_to_asset[target_ip],
                cve=item.get("cve", "UNKNOWN"),
                cvss_score=item.get("cvss_score", 0.0),
                severity=item.get("severity", "Medium"),
                description=item.get("description", ""),
                remediation=item.get("remediation", ""),
                tenant_id=ta["tenant_id"]
            )
            imported_count += 1
        db.log_audit(current_user.email, "vuln_import", detail=f"Imported {imported_count} vulnerabilities from {filename}", tenant_id=current_user.id)
        return {"message": f"Successfully imported {imported_count} vulnerabilities from {filename}", "count": imported_count}

    if "nmaprun" in content_str:
        parsed_assets = parse_nmap_xml(content_str)
        imported_assets = 0
        for a in parsed_assets:
            ip = a.get("ip_address")
            if not ip:
                continue
            db.insert_asset(
                hostname=a.get("hostname") or f"nmap-{ip.replace('.', '-')}",
                ip_address=ip,
                owner="Auto-Imported",
                environment="Production",
                criticality="Medium",
                asset_type=a.get("asset_type", "server"),
                tags=a.get("tags", "Nmap Scan"),
                tenant_id=ta["tenant_id"]
            )
            imported_assets += 1
        db.log_audit(current_user.email, "asset_import", detail=f"Imported {imported_assets} assets from Nmap XML {filename}", tenant_id=current_user.id)
        return {"message": f"Successfully imported {imported_assets} assets from Nmap XML {filename}", "count": imported_assets}

    raise HTTPException(status_code=400, detail="Unsupported format. Please upload Nessus v2 or Nmap XML.")


# ─── Attack Graph & Neo4j Integration ────────────────────────────────────────

@router.get("/attack-graph")
@router.get("/v1/attack-graph")
def get_attack_graph(current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    return build_attack_graph(db, **ta)


@router.get("/attack-chains")
@router.get("/v1/attack-chains")
def get_attack_chains_endpoint(current_user: User = Depends(get_current_user)):
    db = _get_db()
    ta = _tenant_args(current_user)
    events, _ = db.fetch_events_paginated(page=1, limit=500, min_risk=50, **ta)
    return {"chains": get_attack_chains(events)}


@router.get("/attack-graph/neo4j")
@router.get("/v1/attack-graph/neo4j")
def get_neo4j_attack_graph(current_user: User = Depends(get_current_user)):
    from src.attack_graph_neo4j import get_graph, is_configured
    if not is_configured():
        return {"ok": False, "configured": False, "nodes": [], "links": []}
    tenant_id = None if current_user.role == "admin" else current_user.id
    return get_graph(tenant_id=tenant_id)


@router.get("/attack-graph/neo4j/stats")
@router.get("/v1/attack-graph/neo4j/stats")
def get_neo4j_stats(current_user: User = Depends(require_admin)):
    from src.attack_graph_neo4j import stats
    return stats()
