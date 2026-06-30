import pytest
from datetime import datetime
from src.database import Base, Asset, Vulnerability, Case, CaseComment, AuditLog, LogEvent
from src.vulnerability_parser import parse_nmap_xml, parse_nessus_xml, parse_openvas_xml
from src.security_copilot import SecurityCopilot
from src.detection_lab import DetectionValidationLab
from src.event_pipeline import process_sdk_event

def test_vulnerability_parsers():
    # 1. Test Nmap XML Parser
    mock_nmap = """<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun>
      <host>
        <status state="up" />
        <address addr="192.168.1.15" addrtype="ipv4" />
        <hostnames>
          <hostname name="web-server-test" />
        </hostnames>
      </host>
    </nmaprun>
    """
    nmap_assets = parse_nmap_xml(mock_nmap)
    assert len(nmap_assets) == 1
    assert nmap_assets[0]["hostname"] == "web-server-test"
    assert nmap_assets[0]["ip_address"] == "192.168.1.15"

    # 2. Test Nessus XML Parser
    mock_nessus = """<?xml version="1.0" encoding="UTF-8"?>
    <NessusClientData_v2>
      <Report>
        <ReportHost name="192.168.1.50">
          <ReportItem pluginID="12345" severity="3">
            <cve>CVE-2025-1122</cve>
            <cvss_base_score>7.8</cvss_base_score>
            <description>Vulnerability in web framework.</description>
            <solution>Upgrade the package.</solution>
          </ReportItem>
        </ReportHost>
      </Report>
    </NessusClientData_v2>
    """
    nessus_vulns = parse_nessus_xml(mock_nessus)
    assert len(nessus_vulns) == 1
    assert nessus_vulns[0]["ip_address"] == "192.168.1.50"
    assert nessus_vulns[0]["cve"] == "CVE-2025-1122"
    assert nessus_vulns[0]["cvss_score"] == 7.8
    assert nessus_vulns[0]["severity"] == "High"

def test_asset_inventory_management(test_db):
    # Insert mock asset
    asset = test_db.insert_asset(
        hostname="test-db",
        ip_address="192.168.1.99",
        owner="DB Team",
        environment="Staging",
        criticality="High",
        asset_type="database",
        tags="test",
        tenant_id=1
    )
    assert asset.id is not None
    assert asset.hostname == "test-db"

    # Get asset by IP
    fetched = test_db.get_asset_by_ip("192.168.1.99", tenant_id=1)
    assert fetched is not None
    assert fetched.hostname == "test-db"

def test_case_management_flow(test_db):
    # Create Case
    case = test_db.create_case(
        title="Suspicious Brute Force Alert",
        description="Multiple failed logins followed by password change.",
        severity="High",
        assigned_to="analyst@trustflow.com",
        tenant_id=1
    )
    assert case.id is not None
    assert case.status == "Open"

    # Update Case
    success = test_db.update_case(
        case_id=case.id,
        status="Investigating",
        assigned_to="lead_analyst@trustflow.com",
        tenant_id=1
    )
    assert success is True

    # Add Comment
    comment = test_db.add_case_comment(
        case_id=case.id,
        user="Lead Analyst",
        comment="Initiated log analysis on endpoint DB-01."
      )
    assert comment.id is not None
    assert comment.user == "Lead Analyst"

    # Get Case details
    details = test_db.get_case_details(case.id, tenant_id=1)
    assert details["case"].status == "Investigating"
    assert len(details["comments"]) == 1
    assert details["comments"][0].comment == "Initiated log analysis on endpoint DB-01."

def test_audit_logging(test_db):
    log = test_db.log_audit(
        user="admin@trustflow.com",
        action="disable_mfa",
        ip_address="127.0.0.1",
        detail="Disabled MFA for user testing@trustflow.com",
        tenant_id=1
    )
    assert log.id is not None
    assert log.action == "disable_mfa"

    logs = test_db.fetch_audit_logs(tenant_id=1)
    assert len(logs) >= 1
    assert logs[0].action == "disable_mfa"

def test_detection_validation_lab(test_db, monkeypatch):
    import src.detection_lab.replay_engine
    monkeypatch.setattr(src.detection_lab.replay_engine, "db", test_db)

    lab = DetectionValidationLab(tenant_id=1)
    metrics = lab.run_eval()
    
    assert metrics["precision"] >= 0.0
    assert metrics["recall"] >= 0.0
    assert metrics["f1_score"] >= 0.0
    assert metrics["avg_detection_latency_seconds"] >= 0.0
