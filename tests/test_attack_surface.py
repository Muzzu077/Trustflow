import pytest
from datetime import datetime, timedelta
from src.database import AsmScan, AsmAsset, AsmFinding, AsmSchedule
from src.attack_surface.risk_engine import calculate_scan_score, calculate_business_risk, get_grade
from src.attack_surface.discovery import discover_assets, get_cloud_provider
from src.attack_surface.scanner import run_scanner, run_port_scan
from src.attack_surface.report_engine import AsmReportEngine
from src.attack_surface.orchestrator import AsmOrchestrator, trigger_scan
from src.attack_surface.scheduler import check_and_trigger_schedules
from src.ai_pentest.analyst import AIPentestAnalyst

def test_risk_engine():
    # 1. Test score conversion to grades
    assert get_grade(98) == "A+"
    assert get_grade(95) == "A"
    assert get_grade(90) == "B"
    assert get_grade(80) == "C"
    assert get_grade(65) == "D"
    assert get_grade(40) == "F"

    # 2. Test score calculation with mock findings
    findings = [
        {"severity": "Critical"},
        {"severity": "High"},
        {"severity": "Medium"},
        {"severity": "Low"},
        {"severity": "unknown"} # should ignore
    ]
    score, grade = calculate_scan_score(findings)
    # Deductions: -20, -10, -5, -2 -> -37. Score: 63 (Grade D)
    assert score == 63
    assert grade == "D"

    # Test minimum score boundary
    many_findings = [{"severity": "Critical"}] * 10
    score_min, grade_min = calculate_scan_score(many_findings)
    assert score_min == 0
    assert grade_min == "F"

    # 3. Test business risk calculation
    # Formula: CVSS * Criticality * ExploitAvailability * Exposure * Intel
    # Numeric factors directly:
    val_num = calculate_business_risk(7.5, 1.5, 1.0, 1.5, 1.0)
    assert val_num == round(7.5 * 1.5 * 1.0 * 1.5 * 1.0, 2)

    # String factor mapping mapping:
    # "High" Crit (1.5) * "PoC" Expl (1.0) * "External" Expo (1.5) * "High" Intel (1.5)
    val_str = calculate_business_risk(9.8, "High", "PoC", "External", "High")
    expected = round(9.8 * 1.5 * 1.0 * 1.5 * 1.5, 2)
    assert val_str == expected

def test_discovery_fallback():
    # Test cloud provider mapping
    assert get_cloud_provider("104.24.0.1") == "Cloudflare"
    assert get_cloud_provider("3.5.12.3") == "AWS"
    assert get_cloud_provider("34.120.54.10") == "GCP"
    assert get_cloud_provider("40.76.12.4") == "Azure"
    assert get_cloud_provider("138.68.68.68") == "DigitalOcean"
    assert get_cloud_provider("invalid-ip") == "Unknown"
    
    # Discovery must NOT fabricate fake subdomains (e.g. 192.168.1.1 / NameCheap)
    assets = discover_assets("company.invalid")
    assert isinstance(assets, list)
    for asset in assets:
        assert asset.get("ip_address") != "192.168.1.1"
        assert (asset.get("whois_data") or {}).get("registrar") != "NameCheap, Inc."

def test_scanner_findings():
    """Test that scanner engines return properly structured findings."""
    from src.attack_surface.scanner import (
        check_security_headers, check_dns_security, check_exposed_files,
        check_cors, check_open_ports, detect_technologies, check_ssl_tls,
        _finding,
    )

    # Test the _finding helper produces valid structure
    f = _finding(
        "Test Finding", "High", 7.5, "TestTool",
        cwe="CWE-89", owasp="A03:2021-Injection",
        impact="Test impact", remediation="Test fix",
    )
    assert f["title"] == "Test Finding"
    assert f["severity"] == "High"
    assert f["cvss_score"] == 7.5
    assert f["tool_name"] == "TestTool"
    assert f["cwe_id"] == "CWE-89"
    assert f["owasp_category"] == "A03:2021-Injection"
    assert f["impact"] == "Test impact"
    assert f["remediation"] == "Test fix"
    # Optional fields default to None
    assert f["cve_id"] is None
    assert f["request_raw"] is None

    # Test run_scanner returns a list (even on unreachable domains)
    findings = run_scanner("localhost.invalid", "127.0.0.1")
    assert isinstance(findings, list)
    # Each finding should have required keys
    for finding in findings:
        assert "title" in finding
        assert "severity" in finding
        assert finding["severity"] in ("Critical", "High", "Medium", "Low", "Info")
        assert "cvss_score" in finding
        assert isinstance(finding["cvss_score"], (int, float))
        assert "tool_name" in finding


def test_security_header_structure():
    """Test that check_security_headers returns well-formed findings."""
    from src.attack_surface.scanner import check_security_headers
    # Unreachable domain should return empty list, not crash
    findings = check_security_headers("nonexistent.invalid.domain.test")
    assert isinstance(findings, list)


def test_dns_security_structure():
    """Test that check_dns_security returns well-formed findings."""
    from src.attack_surface.scanner import check_dns_security
    # Test against a fake domain - should still produce findings
    # (missing SPF/DMARC/DKIM) or gracefully return empty
    findings = check_dns_security("nonexistent.invalid.domain.test")
    assert isinstance(findings, list)
    for f in findings:
        assert "title" in f
        assert "severity" in f
        assert "tool_name" in f
        assert f["tool_name"] == "TrustFlow DNS Analyzer"


def test_ct_log_search():
    """Test Certificate Transparency log search handles errors gracefully."""
    from src.attack_surface.discovery import _search_ct_logs
    # Unreachable domain should return None, not crash
    result = _search_ct_logs("nonexistent.invalid.domain.test")
    assert result is None or isinstance(result, list)


def test_scan_secrets():
    """Test that scan_secrets correctly matches and masks raw credentials."""
    from src.attack_surface.scanner import scan_secrets
    content = (
        "AWS_KEY=AKIAIOSFODNN7EXAMPLE\n"
        "GITHUB_TOKEN=ghp_123456789012345678901234567890123456\n"
        "OPENAI_KEY=sk-123456789012345678901234567890123456789012345678\n"
        "DB_PASS='super_secret_password'\n"
    )
    findings = scan_secrets(content, "http://localhost/.env", "/.env", "localhost", {"Server": "nginx"})
    assert len(findings) >= 3
    titles = [f["title"] for f in findings]
    assert "Exposed Secret Detected: AWS Access Key ID" in titles
    assert "Exposed Secret Detected: GitHub Personal Access Token" in titles
    assert "Exposed Secret Detected: OpenAI API Key" in titles
    
    # Assert masking is applied
    aws_finding = [f for f in findings if "AWS Access Key ID" in f["title"]][0]
    assert "AKIA" in aws_finding["tool_output"]
    assert "MPLE" in aws_finding["tool_output"]
    assert "AKIAIOSFODNN7EXAMPLE" not in aws_finding["tool_output"]


def test_cve_correlation():
    """Test that correlate_cves correctly identifies vulnerable versions of software."""
    from src.attack_surface.scanner import correlate_cves
    techs = [
        "Server: nginx/1.18.0",
        "Server: Apache/2.4.49",
        "Framework: PHP/7.4.3",
        "CMS: WordPress/5.8.0",
        "CMS: GitLab/13.10.2"
    ]
    findings = correlate_cves(techs, "localhost", {"Server": "nginx"})
    assert len(findings) >= 5
    cves = [f["cve_id"] for f in findings]
    assert "CVE-2021-23017" in cves
    assert "CVE-2021-41773" in cves
    assert "CVE-2024-4577" in cves
    assert "CVE-2022-21661" in cves
    assert "CVE-2021-22205" in cves


def test_api_security():
    """Test that check_api_security returns well-structured findings."""
    from src.attack_surface.scanner import check_api_security
    findings = check_api_security("nonexistent.invalid.domain.test")
    assert isinstance(findings, list)


def test_report_engine():
    # Mock models using dictionary / object mapper
    class MockScan:
        id = 1
        target_domain = "company.com"
        status = "completed"
        score = 88
        grade = "B"
        created_at = datetime.utcnow()
        completed_at = datetime.utcnow()
        __table__ = type("Table", (), {"columns": [
            type("Col", (), {"name": "id"}),
            type("Col", (), {"name": "target_domain"}),
            type("Col", (), {"name": "status"}),
            type("Col", (), {"name": "score"}),
            type("Col", (), {"name": "grade"}),
            type("Col", (), {"name": "created_at"}),
            type("Col", (), {"name": "completed_at"}),
        ]})
        
    class MockAsset:
        id = 1
        scan_id = 1
        domain = "api.company.com"
        parent_domain = "company.com"
        ip = "52.112.98.12"
        technology = '["Python", "FastAPI"]'
        provider = "Azure"
        created_at = datetime.utcnow()
        __table__ = type("Table", (), {"columns": [
            type("Col", (), {"name": "id"}),
            type("Col", (), {"name": "scan_id"}),
            type("Col", (), {"name": "domain"}),
            type("Col", (), {"name": "parent_domain"}),
            type("Col", (), {"name": "ip"}),
            type("Col", (), {"name": "technology"}),
            type("Col", (), {"name": "provider"}),
            type("Col", (), {"name": "created_at"}),
        ]})

    class MockFinding:
        id = 1
        scan_id = 1
        asset_id = 1
        title = "Exposed Environmental Variables (.env)"
        severity = "Critical"
        impact = "Database credentials exposure."
        remediation = "Restrict public folder access."
        cvss_score = 9.8
        cve_id = "N/A"
        cwe_id = "CWE-538"
        owasp_category = "A05:2021-Security Misconfiguration"
        tool_name = "TrustFlow Secret Scanner"
        request_raw = "GET /.env HTTP/1.1"
        response_raw = "HTTP/1.1 200 OK"
        headers_raw = "Server: nginx"
        tool_output = "Found .env"
        ai_explanation = "Exposed environment credentials."
        created_at = datetime.utcnow()
        __table__ = type("Table", (), {"columns": [
            type("Col", (), {"name": "id"}),
            type("Col", (), {"name": "scan_id"}),
            type("Col", (), {"name": "asset_id"}),
            type("Col", (), {"name": "title"}),
            type("Col", (), {"name": "severity"}),
            type("Col", (), {"name": "impact"}),
            type("Col", (), {"name": "remediation"}),
            type("Col", (), {"name": "cvss_score"}),
            type("Col", (), {"name": "cve_id"}),
            type("Col", (), {"name": "cwe_id"}),
            type("Col", (), {"name": "owasp_category"}),
            type("Col", (), {"name": "tool_name"}),
            type("Col", (), {"name": "request_raw"}),
            type("Col", (), {"name": "response_raw"}),
            type("Col", (), {"name": "headers_raw"}),
            type("Col", (), {"name": "tool_output"}),
            type("Col", (), {"name": "ai_explanation"}),
            type("Col", (), {"name": "created_at"}),
        ]})

    engine = AsmReportEngine(MockScan(), [MockAsset()], [MockFinding()])
    
    # 1. Test JSON
    report_json = engine.generate_json()
    assert report_json["metadata"]["target_domain"] == "company.com"
    assert report_json["executive"]["total_assets_discovered"] == 1
    assert report_json["executive"]["severity_distribution"]["Critical"] == 1

    # 2. Test HTML
    report_html = engine.generate_html()
    assert "TrustFlow Security Report" in report_html
    assert "api.company.com" in report_html
    assert "Exposed Environmental Variables" in report_html

    # 3. Test PDF
    report_pdf = engine.generate_pdf()
    assert len(report_pdf) > 100 # Should write a PDF binary output

def test_ai_pentest_analyst():
    analyst = AIPentestAnalyst()
    # Test local fallback behavior since OPENROUTER_API_KEY is not set in test environment
    finding = {
        "title": "Exposed Environmental Variables (.env)",
        "severity": "Critical",
        "cvss_score": 9.8,
        "tool_name": "Secret Scanner"
    }
    analysis = analyst.analyze_finding(finding)
    assert "exposed environmental configuration file" in analysis["ai_explanation"].lower()
    assert "CRITICAL" in analysis["impact"]
    assert "Remove the .env file" in analysis["remediation"]

def test_orchestrator_flow(test_db, monkeypatch):
    # Patch the orchestrator to use the test database
    monkeypatch.setattr("src.attack_surface.orchestrator.db", test_db)
    monkeypatch.setattr("src.attack_surface.scheduler.db", test_db)
    
    # Mock network-dependent functions to avoid real I/O in tests
    def mock_discover(domain):
        return [
            {"domain": domain, "parent_domain": None, "ip": "127.0.0.1",
             "provider": "Test", "technology": ["TestFramework"]},
            {"domain": f"api.{domain}", "parent_domain": domain, "ip": "127.0.0.2",
             "provider": "AWS", "technology": ["Python", "FastAPI"]},
        ]
    
    def mock_scan(domain, ip):
        return [
            {"title": "Missing HSTS Header", "severity": "Medium",
             "cvss_score": 5.4, "tool_name": "TrustFlow Header Analyzer",
             "cve_id": None, "cwe_id": "CWE-319",
             "owasp_category": "A05:2021-Security Misconfiguration",
             "impact": "MitM downgrade attacks possible",
             "remediation": "Add HSTS header",
             "request_raw": f"HEAD / HTTP/1.1\nHost: {domain}",
             "response_raw": "HTTP/1.1 200 OK",
             "headers_raw": "Server: nginx", "tool_output": "Missing HSTS"},
        ]
    
    monkeypatch.setattr("src.attack_surface.orchestrator.discover_assets", mock_discover)
    monkeypatch.setattr("src.attack_surface.orchestrator.run_scanner", mock_scan)
    
    # Trigger scan
    # Let's run run_scan synchronously to test easily
    scan = test_db.insert_asm_scan(target_domain="testtarget.com", tenant_id=1)
    
    AsmOrchestrator.run_scan(scan.id, "testtarget.com", tenant_id=1)
    
    # Verify scan record updated
    scan_updated = test_db.fetch_asm_scan_by_id(scan.id, tenant_id=1)
    assert scan_updated.status == "completed"
    assert scan_updated.progress == 100
    assert scan_updated.score < 100 # should have deductions
    assert scan_updated.grade in ("A+", "A", "B", "C", "D", "F")
    
    # Verify assets were created
    assets = test_db.fetch_asm_assets(tenant_id=1)
    assert len(assets) > 0
    # Filter for scan assets
    scan_assets = [a for a in assets if a.scan_id == scan.id]
    assert len(scan_assets) > 0
    
    # Verify findings were created and AI analysis details populated
    findings = test_db.fetch_asm_findings(tenant_id=1)
    scan_findings = [f for f in findings if f.scan_id == scan.id]
    assert len(scan_findings) > 0
    assert scan_findings[0].ai_explanation is not None
    assert scan_findings[0].impact is not None
    assert scan_findings[0].remediation is not None

def test_scheduler(test_db, monkeypatch):
    # Patch scheduler to use test database
    monkeypatch.setattr("src.attack_surface.scheduler.db", test_db)
    monkeypatch.setattr("src.attack_surface.orchestrator.db", test_db)
    
    # Insert a schedule that is due (last_run is None)
    sched = test_db.insert_asm_schedule(target_domain="scheduledtarget.com", frequency="daily", tenant_id=1)
    assert sched.active is True
    assert sched.last_run is None
    
    # Run scheduler check
    # We monkeypatch trigger_scan to count calls rather than start threads
    triggered = []
    def mock_trigger_scan(target_domain, tenant_id):
        triggered.append((target_domain, tenant_id))
        # Return a mock scan id
        return 999
    
    monkeypatch.setattr("src.attack_surface.scheduler.trigger_scan", mock_trigger_scan)
    
    check_and_trigger_schedules()
    
    # Check that trigger_scan was called
    assert len(triggered) == 1
    assert triggered[0] == ("scheduledtarget.com", 1)
    
    # Verify schedule last_run was updated in database
    session = test_db.Session()
    db_sched = session.query(AsmSchedule).filter(AsmSchedule.id == sched.id).first()
    assert db_sched.last_run is not None
    session.close()
