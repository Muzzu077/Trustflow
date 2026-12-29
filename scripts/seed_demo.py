#!/usr/bin/env python3
"""
TrustFlow Demo Data Seeder — corrected column names
Demo creds:  demo@trustflow.ai / TrustFlow@Demo2024
"""
import os, sys, json, random, hashlib, secrets
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.database import (
    db, User, Application, ApiKey, LogEvent, Incident,
    IOC, Asset, Vulnerability, Case, CaseComment, Playbook,
    NotificationPreference,
)
from src.auth import hash_password

DEMO_EMAIL    = "demo@trustflow.ai"
DEMO_PASSWORD = "TrustFlow@Demo2024"
DEMO_NAME     = "Alex Morgan (Demo)"
NOW = datetime.now(timezone.utc)

def ts(days_ago=0, hours_ago=0, minutes_ago=0):
    return NOW - timedelta(days=days_ago, hours=hours_ago, minutes=minutes_ago)

def rand_ip(internal=False):
    if internal:
        return f"10.{random.randint(0,5)}.{random.randint(1,50)}.{random.randint(1,254)}"
    return f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"

print("=" * 60)
print("  TrustFlow Demo Seeder")
print("=" * 60)

session = db.Session()
try:
    # 1. Demo User
    print("\n[1/9] Creating demo user...")
    user = session.query(User).filter_by(email=DEMO_EMAIL).first()
    if not user:
        user = User(
            email=DEMO_EMAIL, password_hash=hash_password(DEMO_PASSWORD),
            display_name=DEMO_NAME, role="admin", is_active=True,
            created_at=ts(days_ago=90),
        )
        session.add(user); session.flush()
        print(f"   created: {DEMO_EMAIL}")
    else:
        user.password_hash = hash_password(DEMO_PASSWORD)
        user.display_name = DEMO_NAME; user.role = "admin"
        session.flush()
        print(f"   updated: {DEMO_EMAIL}")
    uid = user.id

    # 2. Applications
    print("\n[2/9] Applications...")
    apps_cfg = [
        ("PaymentService","payment-service","Core payment processing","production"),
        ("AuthGateway","auth-gateway","Auth & session management","production"),
        ("DataPipeline","data-pipeline","Customer analytics ETL","staging"),
        ("AdminPanel","admin-panel","Internal admin control panel","production"),
        ("MobileAPI","mobile-api","iOS/Android REST API","production"),
    ]
    apps = []
    for name, slug, desc, env in apps_cfg:
        app = session.query(Application).filter_by(tenant_id=uid, slug=slug).first()
        if not app:
            app = Application(tenant_id=uid, name=name, slug=slug, description=desc,
                              environment=env, status="active",
                              created_at=ts(days_ago=random.randint(10,80)))
            session.add(app); session.flush()
        apps.append(app)
    print(f"   {len(apps)} apps")

    # 3. API Keys
    print("\n[3/9] API Keys...")
    for app in apps[:3]:
        if not session.query(ApiKey).filter_by(application_id=app.id).first():
            raw = secrets.token_urlsafe(32)
            session.add(ApiKey(
                user_id=uid, application_id=app.id,
                name=f"{app.name} Key", prefix=f"tf_{app.slug[:6]}_",
                key_hash=hashlib.sha256(raw.encode()).hexdigest(),
                created_at=ts(days_ago=20), is_active=True,
                last_used_at=ts(hours_ago=random.randint(1,24)),
            ))
    session.flush(); print("   done")

    # 4. Log Events — using actual column names
    print("\n[4/9] Log events (300)...")
    # LogEvent columns: user, role, ip, action, status, resource,
    #   anomaly_score, risk_score, attack_type, ml_confidence,
    #   country, hostname, event_type, tenant_id, application_id, timestamp
    attack_scenarios = [
        ("sql_injection","CRITICAL","SQL injection payload detected in /api/users","attacker","anonymous","request"),
        ("brute_force","HIGH","Password spray: 127 failed logins","authentication","bot@evil.com","login"),
        ("credential_theft","CRITICAL","Admin credentials exfiltrated","exfiltration","admin","data"),
        ("xss","MEDIUM","Stored XSS in profile field","injection","user123","web"),
        ("privilege_esc","HIGH","Privilege escalation: uid 1042 → root","escalation","jsmith","system"),
        ("data_exfil","CRITICAL","Bulk download: 2.3GB via /api/reports","exfiltration","analyst","data"),
        ("anomaly","MEDIUM","UEBA: login at 03:14 AM from new country","anomaly","cto@corp.com","login"),
        ("port_scan","LOW","Sequential port scan detected","reconnaissance","scanner","network"),
        ("malware","CRITICAL","C2 beacon detected on port 4444","c2","workstation-07","endpoint"),
        ("insider_threat","HIGH","Mass file access: 12,400 records in 8 min","exfiltration","resigned_emp","data"),
        ("api_abuse","MEDIUM","Rate limit bypass: 8,200 req/min","abuse","mobile-client","api"),
        ("lateral_movement","HIGH","SMB lateral movement across hosts","lateral","svc-account","network"),
        ("zero_day","CRITICAL","Zero-day exploit attempt on Apache 2.4.51","exploit","apt28","web"),
        ("phishing","HIGH","Phishing link clicked from email","social","mkelley","email"),
        ("ransomware","CRITICAL","File encryption activity: 1,200 files","ransomware","workstation-12","endpoint"),
        ("normal","LOW","Routine login","authentication","dev-user","login"),
        ("normal","LOW","Health check from monitoring","monitoring","monitor","health"),
    ]
    countries = ["US","CN","RU","DE","BR","IR","KP","IN","FR","GB"]
    hostnames = ["prod-db-01","prod-api-01","workstation-12","auth-gateway","bastion-01","prod-nginx","jenkins-ci"]
    statuses  = ["blocked","allowed","flagged","alerted","contained"]

    existing = session.query(LogEvent).filter_by(tenant_id=uid).count()
    if existing < 50:
        for _ in range(300):
            atk, sev, action_desc, role, usr, resource = random.choice(attack_scenarios)
            src_ip = rand_ip(internal=(atk in ["lateral_movement","insider_threat","privilege_esc"]))
            risk = {"CRITICAL":random.uniform(82,99),"HIGH":random.uniform(65,82),
                    "MEDIUM":random.uniform(40,65),"LOW":random.uniform(5,40)}[sev]
            session.add(LogEvent(
                tenant_id=uid, application_id=random.choice(apps).id,
                timestamp=ts(days_ago=random.randint(0,30), hours_ago=random.randint(0,23),
                             minutes_ago=random.randint(0,59)),
                user=usr, role=role, ip=src_ip,
                action=action_desc, status=random.choice(statuses),
                resource=resource,
                anomaly_score=round(random.uniform(0,1),3),
                risk_score=round(risk,2),
                time_risk=round(random.uniform(0,1),3),
                role_risk=round(random.uniform(0,1),3),
                resource_risk=round(random.uniform(0,1),3),
                explanation=f"ML detected {atk} pattern with {round(risk,1)}% confidence",
                attack_type=atk,
                ml_confidence=round(random.uniform(0.7,0.99),3),
                country=random.choice(countries),
                hostname=random.choice(hostnames),
                event_type=resource,
            ))
        session.flush(); print("   300 events added")
    else:
        print(f"   skipped ({existing} exist)")

    # 5. Incidents — using actual column names
    # Incident columns: log_event_id, timestamp, status, owner, note,
    #   risk_score, user, action, response_actions, attack_type,
    #   detected_at, responded_at, resolved_at, tenant_id, application_id
    print("\n[5/9] Incidents...")
    incs_cfg = [
        ("APT28 Credential Harvest Campaign","open",
         "Russian threat actor APT28 conducting spear-phishing against finance team. 3 accounts compromised. Lateral movement to AD detected.",
         "apt28","credential_theft",94.7,0, None, None),
        ("Ransomware Pre-Staging Detected","investigating",
         "Cobalt Strike beacon on WORKSTATION-12. Files catalogued pre-encryption. Machine isolated.",
         "soc-lead","ransomware",97.2,1, ts(days_ago=1,hours_ago=2), None),
        ("SQL Injection on Payment API","resolved",
         "Automated scanner hitting /api/payments. WAF blocked 99%. No data exfiltrated.",
         "riley-park","sql_injection",78.4,3, ts(days_ago=3), ts(days_ago=2)),
        ("Insider Data Exfiltration","open",
         "Resigned employee bulk-exporting customer PII. DLP triggered.",
         "jordan-lee","insider_threat",88.1,0, None, None),
        ("Brute Force on Admin Portal","resolved",
         "147,000 login attempts from Tor exit nodes. No breach.",
         "sam-chen","brute_force",72.3,5, ts(days_ago=5), ts(days_ago=4)),
        ("Lateral Movement via SMB","investigating",
         "Compromised service account moving across 7 internal hosts via SMB.",
         "alex-morgan","lateral_movement",85.6,1, ts(days_ago=1), None),
        ("Zero-Day Exploit Attempt","open",
         "CVE-2024-38816 payload against Apache 2.4.51. Sandboxed. Patch in progress.",
         "soc-lead","zero_day",96.3,0, None, None),
        ("Anomalous API Usage","resolved",
         "8x baseline API volume from mobile client. Misconfigured retry loop.",
         "riley-park","api_abuse",52.1,7, ts(days_ago=7), ts(days_ago=6)),
        ("XSS in User Profiles","resolved",
         "Stored XSS via SVG payload. 23 profiles cleaned.",
         "sam-chen","xss",61.8,4, ts(days_ago=4), ts(days_ago=3)),
        ("Phishing Campaign — CFO Target","investigating",
         "Spear-phishing targeting CFO. 2 clicks. Blocked by proxy.",
         "alex-morgan","phishing",83.4,1, ts(days_ago=1), None),
        ("Cloud Storage Misconfiguration","resolved",
         "S3 bucket public for 4 hours. No malicious access.",
         "jordan-lee","anomaly",55.7,6, ts(days_ago=6), ts(days_ago=5)),
        ("Privilege Escalation — Sudo Abuse","open",
         "Dev account escalated to root via sudo misconfig. Backdoor cron found.",
         "soc-lead","privilege_esc",81.2,0, None, None),
    ]
    for title, status, note, owner, atype, risk, days, resp_at, res_at in incs_cfg:
        if not session.query(Incident).filter_by(tenant_id=uid, note=note[:50]).first():
            session.add(Incident(
                tenant_id=uid, application_id=random.choice(apps).id,
                timestamp=ts(days_ago=days, hours_ago=random.randint(0,12)),
                status=status, owner=owner, note=note,
                risk_score=risk, user=owner,
                action=f"Investigating {atype} incident",
                attack_type=atype,
                detected_at=ts(days_ago=days, hours_ago=random.randint(0,12)),
                responded_at=resp_at, resolved_at=res_at,
                response_actions=json.dumps(["alert_soc","create_ticket","notify_manager"]),
            ))
    session.flush(); print(f"   {len(incs_cfg)} incidents")

    # 6. Cases
    print("\n[6/9] Cases + comments...")
    # Case columns: title, description, severity, status, assigned_to,
    #   evidence, resolution_notes, attachments, created_at, updated_at, tenant_id
    cases_cfg = [
        ("IR-2024-001: APT Campaign Investigation","critical","open",
         "Forensic investigation of APT28 campaign. Scope: 3 accounts, AD, 2 servers.",
         "Alex Morgan", "Memory dumps, network captures, AD event logs"),
        ("IR-2024-002: Ransomware Incident","critical","investigating",
         "Cobalt Strike + ransomware staging on WORKSTATION-12.",
         "Sam Chen", "Beacon config, affected hosts list, disk images"),
        ("IR-2024-003: Insider Threat Review","high","open",
         "HR-triggered investigation of data exfiltration by departing employee.",
         "Jordan Lee", "DLP logs, email exports, access timeline"),
        ("IR-2024-004: SQL Injection RCA","medium","closed",
         "Post-incident root cause analysis of payment API SQL injection.",
         "Riley Park", "WAF logs, payloads captured, patch notes"),
        ("IR-2024-005: Zero-Day Response","critical","investigating",
         "CVE-2024-38816 patch deployment and impact assessment.",
         "Alex Morgan", "Exploit payload, affected endpoints, CVE advisory"),
    ]
    for title, severity, status, desc, assignee, evidence in cases_cfg:
        if not session.query(Case).filter_by(tenant_id=uid, title=title).first():
            case = Case(
                tenant_id=uid, title=title, description=desc,
                severity=severity, status=status, assigned_to=assignee,
                evidence=evidence,
                attachments=json.dumps(["evidence.zip","timeline.xlsx","pcap.gz"]),
                created_at=ts(days_ago=random.randint(1,15)),
                updated_at=ts(hours_ago=random.randint(1,48)),
            )
            session.add(case); session.flush()
            for comment_text in [
                f"Initial triage complete. Severity confirmed: {severity.upper()}.",
                "Evidence collected and hash-verified. Chain of custody maintained.",
                "ML timeline analysis: attack began 6h before detection.",
            ]:
                session.add(CaseComment(
                    case_id=case.id, tenant_id=uid,
                    user=random.choice(["Alex Morgan","Sam Chen","Jordan Lee"]),
                    comment=comment_text,
                    created_at=ts(days_ago=random.randint(0,5), hours_ago=random.randint(0,20)),
                ))
    session.flush(); print(f"   {len(cases_cfg)} cases + comments")

    # 7. IOCs — actual columns: type, value, source, risk_score, description, created_at, last_seen, tenant_id
    print("\n[7/9] IOCs...")
    iocs_cfg = [
        ("ip","185.220.101.47","APT28",85,"Tor exit node used in brute force campaign"),
        ("ip","45.142.212.100","DarkSide",97,"Cobalt Strike C2 server"),
        ("ip","195.54.160.149","REvil",90,"Known ransomware infrastructure"),
        ("ip","5.188.210.220","Unknown",60,"SQL injection scanner"),
        ("domain","evil-docs-signin.ru","APT28",95,"DocuSign phishing domain"),
        ("domain","update-microsoft-patch.com","APT29",88,"Malware C2 domain"),
        ("hash", hashlib.sha256(b"trustflow-demo-sample-payload-1").hexdigest(), "DemoSample", 96, "Synthetic demo hash indicator #1 (not real malware)"),
        ("hash", hashlib.sha256(b"trustflow-demo-sample-payload-2").hexdigest(), "DemoSample", 89, "Synthetic demo hash indicator #2 (not real malware)"),
        ("hash", hashlib.sha256(b"trustflow-demo-sample-payload-3").hexdigest(), "DemoSample", 87, "Synthetic demo hash indicator #3 (not real malware)"),
        ("url","http://45.142.212.100/update.exe","DarkSide",97,"Cobalt Strike stager"),
        ("url","https://evil-docs-signin.ru/auth","APT28",93,"Phishing harvester page"),
        ("email","noreply@evil-docs-signin.ru","APT28",91,"Phishing sender address"),
        ("ip","8.8.8.8","Benign",5,"Google DNS — monitoring baseline"),
        ("domain","trustflow.ai","Internal",0,"Own domain — whitelist"),
    ]
    if session.query(IOC).filter_by(tenant_id=uid).count() < 5:
        for ioc_type, value, source, risk, desc in iocs_cfg:
            session.add(IOC(
                tenant_id=uid, type=ioc_type, value=value,
                source=source, risk_score=risk, description=desc,
                created_at=ts(days_ago=random.randint(1,60)),
                last_seen=ts(hours_ago=random.randint(0,72)),
            ))
        session.flush()
    print(f"   {len(iocs_cfg)} IOCs")

    # 8. Assets + Vulns
    # Asset columns: hostname, ip_address, owner, environment, criticality, asset_type, tags, tenant_id
    # Vuln columns: asset_id, cve, cvss_score, severity, description, remediation, published_date, tenant_id
    print("\n[8/9] Assets + Vulns...")
    if session.query(Asset).filter_by(tenant_id=uid).count() < 5:
        asset_objs = []
        for hostname, ip, criticality, atype, env in [
            ("prod-db-01","10.2.1.10","critical","database","production"),
            ("prod-api-01","10.2.1.20","high","application","production"),
            ("prod-nginx","10.2.1.5","high","network","production"),
            ("workstation-12","10.0.5.12","critical","workstation","production"),
            ("auth-gateway","10.2.2.1","critical","application","production"),
            ("jenkins-ci","10.2.4.1","high","server","production"),
            ("bastion-01","10.0.0.1","critical","network","production"),
        ]:
            a = Asset(
                tenant_id=uid, hostname=hostname, ip_address=ip,
                owner="ops-team", environment=env, criticality=criticality,
                asset_type=atype, tags=json.dumps(["production","demo"]),
                created_at=ts(days_ago=random.randint(10,90)),
            )
            session.add(a); session.flush()
            asset_objs.append(a)

        for asset, cve, cvss, sev, desc, remedy in [
            (asset_objs[0],"CVE-2024-1597",9.8,"critical","PostgreSQL SQL injection","Upgrade to 14.11"),
            (asset_objs[1],"CVE-2024-38816",9.8,"critical","Apache path traversal","Patch to 2.4.52"),
            (asset_objs[2],"CVE-2023-44487",7.5,"high","HTTP/2 Rapid Reset DoS","Update to nginx 1.25.3"),
            (asset_objs[3],"CVE-2024-21413",9.8,"critical","Outlook RCE vulnerability","Apply MS24-012 patch"),
            (asset_objs[4],"CVE-2024-3400",10.0,"critical","PAN-OS command injection","Apply vendor advisory"),
            (asset_objs[5],"CVE-2024-23897",9.8,"high","Jenkins CLI argument injection","Update to Jenkins 2.442"),
        ]:
            session.add(Vulnerability(
                tenant_id=uid, asset_id=asset.id, cve=cve, cvss_score=cvss,
                severity=sev, description=desc, remediation=remedy,
                published_date=ts(days_ago=random.randint(1,60)),
                created_at=ts(days_ago=random.randint(1,30)),
            ))
        session.flush()
    print("   assets + vulns seeded")

    # 9. SOAR Playbooks
    print("\n[9/9] Playbooks...")
    if session.query(Playbook).filter_by(tenant_id=uid).count() < 3:
        for name, desc, triggers, min_risk, steps in [
            ("Critical Alert Auto-Triage",
             "Escalate incident status and dispatch alert on CRITICAL events",
             ["sql_injection","credential_theft","malware","ransomware","zero_day"], 85.0,
             [{"type":"set_incident_status","params":{"status":"INVESTIGATING"}},
              {"type":"dispatch_alert","params":{"severity_override":"CRITICAL"}}]),
            ("Brute Force Auto-Block",
             "Block attacker IP and notify SOC",
             ["brute_force"], 65.0,
             [{"type":"block_ip","params":{"duration_seconds":86400}},
              {"type":"dispatch_alert","params":{"severity_override":"HIGH"}}]),
            ("Ransomware Containment",
             "Block source IP, disable account, and dispatch critical alert",
             ["ransomware","malware"], 90.0,
             [{"type":"block_ip","params":{"duration_seconds":86400}},
              {"type":"disable_account","params":{}},
              {"type":"dispatch_alert","params":{"severity_override":"CRITICAL"}}]),
            ("Insider Threat Response",
             "Disable suspicious account and escalate incident",
             ["insider_threat","data_exfil"], 70.0,
             [{"type":"disable_account","params":{}},
              {"type":"set_incident_status","params":{"status":"INVESTIGATING"}},
              {"type":"dispatch_alert","params":{"severity_override":"HIGH"}}]),
            ("Zero-Day Triage & Export",
             "Block source IP, dispatch critical alert, and export to SIEM",
             ["zero_day"], 80.0,
             [{"type":"block_ip","params":{"duration_seconds":86400}},
              {"type":"dispatch_alert","params":{"severity_override":"CRITICAL"}},
              {"type":"siem_export","params":{}}]),
        ]:
            session.add(Playbook(
                tenant_id=uid, name=name, description=desc, enabled=True,
                trigger_attack_types=",".join(triggers),
                trigger_min_risk=min_risk, steps=json.dumps(steps),
                created_at=ts(days_ago=random.randint(5,40)),
            ))
        session.flush()
    print("   5 playbooks")

    # Notification preferences
    if not session.query(NotificationPreference).filter_by(user_id=uid).first():
        session.add(NotificationPreference(
            user_id=uid, email_address=DEMO_EMAIL,
            enable_email=True, min_severity="HIGH",
        ))
        session.flush()

    session.commit()
    print(f"""
{"=" * 60}
  Demo seeding COMPLETE!
{"=" * 60}
  Email    : {DEMO_EMAIL}
  Password : {DEMO_PASSWORD}
  Role     : Admin

  Data loaded:
    5 Applications (PaymentService, AuthGateway, DataPipeline...)
    300 Log Events (15 attack types, last 30 days)
    12 Incidents   (CRITICAL/HIGH/MEDIUM, mixed statuses)
    5  Cases       (with investigator comments)
    14 IOCs        (IPs, domains, hashes, URLs)
    7  Assets + 6  CVEs
    5  SOAR Playbooks
{"=" * 60}
""")

except Exception as e:
    session.rollback()
    import traceback; traceback.print_exc()
    sys.exit(1)
finally:
    session.close()
