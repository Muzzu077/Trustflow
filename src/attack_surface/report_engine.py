"""
TrustFlow Attack Surface Management — Report Engine

Generates Executive, Technical, and Compliance reports.
Supports HTML, JSON, and PDF (via reportlab) outputs.
"""

import json
import logging
from io import BytesIO
from datetime import datetime
from typing import List, Dict, Any, Union

logger = logging.getLogger("trustflow.asm.report")

# Try to import ReportLab for PDF generation
try:
    from reportlab.lib.pagesizes import letter
    from reportlab.lib import colors
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether
    )
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False
    logger.warning("ReportLab is not installed. PDF report generation will use fallback.")

# Base Compliance Framework mappings for known findings
COMPLIANCE_MAPPINGS = {
    "Exposed Environmental Variables (.env)": {
        "soc2": ["CC6.1", "CC6.2", "CC6.6"],
        "iso27001": ["A.9.4.1", "A.12.6.1"],
        "nist": ["CM-8", "RA-5", "SA-11"],
        "owasp": "A05:2021-Security Misconfiguration"
    },
    "SQL Injection on Login Endpoint": {
        "soc2": ["CC6.6", "CC7.1"],
        "iso27001": ["A.14.2.5", "A.12.6.1"],
        "nist": ["SI-10", "SA-11"],
        "owasp": "A03:2021-Injection"
    },
    "Apache HTTP Server Path Traversal and Remote Code Execution (CVE-2021-41773)": {
        "soc2": ["CC7.1", "CC8.1"],
        "iso27001": ["A.12.6.1", "A.12.5.1"],
        "nist": ["SI-2", "RA-5"],
        "owasp": "A06:2021-Vulnerable and Outdated Components"
    },
    "Outdated Nginx Version Vulnerable to Resolver Off-by-one (CVE-2021-23017)": {
        "soc2": ["CC7.1", "CC8.1"],
        "iso27001": ["A.12.6.1"],
        "nist": ["SI-2", "RA-5"],
        "owasp": "A06:2021-Vulnerable and Outdated Components"
    },
    "Missing HTTP Strict Transport Security (HSTS) Header": {
        "soc2": ["CC6.6"],
        "iso27001": ["A.13.2.1"],
        "nist": ["SC-8", "SC-13"],
        "owasp": "A05:2021-Security Misconfiguration"
    },
    "GitLab Arbitrary File Read and RCE (CVE-2021-22205)": {
        "soc2": ["CC7.1", "CC8.1"],
        "iso27001": ["A.12.6.1"],
        "nist": ["SI-2", "RA-5"],
        "owasp": "A06:2021-Vulnerable and Outdated Components"
    }
}

class AsmReportEngine:
    def __init__(self, scan: Any, assets: List[Any], findings: List[Any]):
        """
        Args:
            scan: AsmScan SQLAlchemy model or dict
            assets: List of AsmAsset SQLAlchemy models or dicts
            findings: List of AsmFinding SQLAlchemy models or dicts
        """
        self.scan = scan
        self.assets = assets
        self.findings = findings
        
        # Serialize fields into dict lists for easier mapping
        self.scan_dict = self._to_dict(scan)
        self.assets_list = [self._to_dict(a) for a in assets]
        self.findings_list = [self._to_dict(f) for f in findings]
        
    def _to_dict(self, obj: Any) -> Dict[str, Any]:
        if isinstance(obj, dict):
            return obj
        # Convert SQLAlchemy object to dictionary
        d = {}
        for column in obj.__table__.columns:
            val = getattr(obj, column.name)
            if isinstance(val, datetime):
                val = val.isoformat()
            d[column.name] = val
        return d

    def _get_compliance_mapping(self, title: str, severity: str, owasp_cat: str) -> Dict[str, Any]:
        """
        Resolves the SOC 2, ISO 27001, NIST SP 800-53, and OWASP mapping for a finding.
        """
        if title in COMPLIANCE_MAPPINGS:
            return COMPLIANCE_MAPPINGS[title]
            
        # Dynamic fallback resolution based on severity and categories
        mapping = {
            "soc2": ["CC7.1"],
            "iso27001": ["A.12.6.1"],
            "nist": ["RA-5"],
            "owasp": owasp_cat or "A05:2021-Security Misconfiguration"
        }
        
        severity_lower = severity.lower() if severity else "low"
        if severity_lower == "critical":
            mapping["soc2"] = ["CC7.1", "CC7.2", "CC6.6"]
            mapping["iso27001"] = ["A.12.6.1", "A.14.2.5"]
            mapping["nist"] = ["RA-5", "SI-10"]
        elif severity_lower == "high":
            mapping["soc2"] = ["CC7.1", "CC7.2"]
            mapping["iso27001"] = ["A.12.6.1"]
            mapping["nist"] = ["RA-5", "SI-2"]
            
        return mapping

    def generate_json(self) -> Dict[str, Any]:
        """
        Generates the structured JSON containing Executive, Technical, and Compliance sections.
        """
        # Calculate severity stats
        severity_stats = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for f in self.findings_list:
            sev = f.get("severity", "Low").capitalize()
            if sev in severity_stats:
                severity_stats[sev] += 1
                
        # Provider stats
        provider_stats = {}
        for a in self.assets_list:
            prov = a.get("provider") or "Unknown"
            provider_stats[prov] = provider_stats.get(prov, 0) + 1

        # Build Compliance Mapping
        compliance_findings = []
        for f in self.findings_list:
            cmap = self._get_compliance_mapping(
                f.get("title", ""), 
                f.get("severity", "Low"), 
                f.get("owasp_category", "")
            )
            compliance_findings.append({
                "finding_id": f.get("id"),
                "title": f.get("title"),
                "severity": f.get("severity"),
                "soc2_controls": cmap["soc2"],
                "iso27001_controls": cmap["iso27001"],
                "nist_controls": cmap["nist"],
                "owasp_category": cmap["owasp"]
            })

        return {
            "metadata": {
                "report_generated_at": datetime.utcnow().isoformat(),
                "scan_id": self.scan_dict.get("id"),
                "target_domain": self.scan_dict.get("target_domain"),
                "status": self.scan_dict.get("status"),
                "score": self.scan_dict.get("score"),
                "grade": self.scan_dict.get("grade"),
                "created_at": self.scan_dict.get("created_at"),
                "completed_at": self.scan_dict.get("completed_at"),
            },
            "executive": {
                "summary": f"Attack Surface scan completed for {self.scan_dict.get('target_domain')}. Overall security posture score is {self.scan_dict.get('score')} ({self.scan_dict.get('grade')}). Discovered {len(self.assets_list)} assets.",
                "total_assets_discovered": len(self.assets_list),
                "total_findings": len(self.findings_list),
                "severity_distribution": severity_stats,
                "cloud_provider_distribution": provider_stats
            },
            "technical": {
                "assets": [
                    {
                        "domain": a.get("domain"),
                        "ip": a.get("ip"),
                        "provider": a.get("provider"),
                        "technology": json.loads(a.get("technology", "[]")) if isinstance(a.get("technology"), str) else a.get("technology", [])
                    } for a in self.assets_list
                ],
                "findings": [
                    {
                        "id": f.get("id"),
                        "title": f.get("title"),
                        "severity": f.get("severity"),
                        "cvss_score": f.get("cvss_score"),
                        "cve_id": f.get("cve_id"),
                        "cwe_id": f.get("cwe_id"),
                        "owasp_category": f.get("owasp_category"),
                        "tool_name": f.get("tool_name"),
                        "impact": f.get("impact"),
                        "remediation": f.get("remediation"),
                        "request_raw": f.get("request_raw"),
                        "response_raw": f.get("response_raw"),
                        "headers_raw": f.get("headers_raw"),
                        "ai_explanation": f.get("ai_explanation")
                    } for f in self.findings_list
                ]
            },
            "compliance": {
                "mapped_findings": compliance_findings
            }
        }

    def generate_html(self) -> str:
        """
        Generates a gorgeous, self-contained HTML report with CSS styling.
        """
        data = self.generate_json()
        meta = data["metadata"]
        exec_sum = data["executive"]
        tech = data["technical"]
        comp = data["compliance"]
        
        # Color coding for severity
        sev_colors = {
            "critical": "#dc2626", # Red
            "high": "#ea580c",     # Orange
            "medium": "#eab308",   # Yellow
            "low": "#3b82f6"       # Blue
        }

        import html as _html
        esc = lambda v: _html.escape(str(v) if v is not None else "", quote=True)

        # Severity badges CSS helper
        def get_badge(sev: str) -> str:
            color = sev_colors.get(str(sev).lower(), "#6b7280")
            return f'<span style="background-color: {color}; color: white; padding: 2px 8px; border-radius: 4px; font-weight: bold; font-size: 0.8rem;">{esc(str(sev).upper())}</span>'

        # Assets rows
        assets_rows = ""
        for a in tech["assets"]:
            techs = ", ".join(str(t) for t in a["technology"]) if a["technology"] else "None"
            assets_rows += f"""
            <tr>
                <td>{esc(a['domain'])}</td>
                <td>{esc(a['ip'] or 'N/A')}</td>
                <td>{esc(a['provider'] or 'Unknown')}</td>
                <td>{esc(techs)}</td>
            </tr>
            """

        # Findings rows
        findings_html = ""
        for f in tech["findings"]:
            cve_str = f"({esc(f['cve_id'])})" if f['cve_id'] and f['cve_id'] != "N/A" else ""
            ai_html = (
                f"<p><strong>AI Security Copilot Explanation:</strong><br>"
                f"<span style='font-style: italic; color: #4b5563;'>{esc(f['ai_explanation'])}</span></p>"
                if f.get('ai_explanation') else ""
            )
            ev_html = (
                f'''<details>
                        <summary style="font-weight: bold; cursor: pointer; color: #2563eb; margin-top: 10px;">View Raw HTTP Evidence</summary>
                        <pre style="background: #f3f4f6; padding: 10px; border-radius: 4px; overflow-x: auto; font-family: monospace; font-size: 0.85rem; margin-top: 5px;">{esc(f['request_raw'] or '')}\n\n{esc(f['response_raw'] or '')}</pre>
                    </details>'''
                if f['request_raw'] or f['response_raw'] else ''
            )
            findings_html += f"""
            <div class="finding-card">
                <div class="finding-header">
                    <span style="font-size: 1.2rem; font-weight: bold;">{esc(f['title'])} {cve_str}</span>
                    {get_badge(f['severity'])}
                </div>
                <div class="finding-details">
                    <p><strong>CVSS Score:</strong> {esc(f['cvss_score'] or '0.0')} | <strong>CWE ID:</strong> {esc(f['cwe_id'] or 'N/A')} | <strong>OWASP:</strong> {esc(f['owasp_category'] or 'N/A')} | <strong>Tool:</strong> {esc(f['tool_name'])}</p>
                    <p><strong>Business Impact:</strong><br>{esc(f['impact'] or 'N/A')}</p>
                    <p><strong>Remediation Guidance:</strong><br>{esc(f['remediation'] or 'N/A')}</p>
                    {ai_html}
                    {ev_html}
                </div>
            </div>
            """

        # Compliance rows
        compliance_rows = ""
        for c in comp["mapped_findings"]:
            soc2 = esc(", ".join(c["soc2_controls"]))
            iso = esc(", ".join(c["iso27001_controls"]))
            nist = esc(", ".join(c["nist_controls"]))
            compliance_rows += f"""
            <tr>
                <td><strong>{esc(c['title'])}</strong></td>
                <td>{get_badge(c['severity'])}</td>
                <td>{soc2}</td>
                <td>{iso}</td>
                <td>{nist}</td>
                <td>{esc(c['owasp_category'])}</td>
            </tr>
            """

        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Attack Surface Scan - {esc(meta['target_domain'])}</title>
            <style>
                body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; line-height: 1.5; color: #1f2937; margin: 0; padding: 20px; background-color: #f9fafb; }}
                .container {{ max-width: 1000px; margin: 0 auto; background: white; padding: 40px; border-radius: 8px; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.1); }}
                .header {{ border-bottom: 2px solid #e5e7eb; padding-bottom: 20px; margin-bottom: 30px; display: flex; justify-content: space-between; align-items: center; }}
                .score-badge {{ padding: 15px 25px; border-radius: 8px; text-align: center; color: white; background: #1e3a8a; font-weight: bold; }}
                .score-value {{ font-size: 2.5rem; line-height: 1; }}
                .score-grade {{ font-size: 1.2rem; opacity: 0.9; }}
                h1, h2, h3 {{ color: #1e3a8a; }}
                .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 30px; }}
                .stat-card {{ background: #f3f4f6; padding: 20px; border-radius: 6px; text-align: center; }}
                .stat-val {{ font-size: 1.8rem; font-weight: bold; color: #1e3a8a; }}
                table {{ width: 100%; border-collapse: collapse; margin-top: 15px; margin-bottom: 30px; }}
                th, td {{ border: 1px solid #e5e7eb; padding: 12px; text-align: left; }}
                th {{ background-color: #f3f4f6; color: #1e3a8a; font-weight: bold; }}
                .finding-card {{ border: 1px solid #e5e7eb; border-radius: 6px; padding: 20px; margin-bottom: 20px; background-color: #fff; }}
                .finding-header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #f3f4f6; padding-bottom: 10px; margin-bottom: 15px; }}
                .finding-details p {{ margin: 8px 0; }}
                .nav-tabs {{ display: flex; border-bottom: 2px solid #e5e7eb; margin-bottom: 20px; }}
                .tab-btn {{ padding: 10px 20px; cursor: pointer; border: none; background: none; font-size: 1.1rem; font-weight: bold; color: #4b5563; }}
                .tab-btn.active {{ border-bottom: 3px solid #1e3a8a; color: #1e3a8a; }}
                .tab-content {{ display: none; }}
                .tab-content.active {{ display: block; }}
            </style>
            <script>
                function switchTab(tabId) {{
                    document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
                    document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
                    document.getElementById(tabId).classList.add('active');
                    event.target.classList.add('active');
                }}
            </script>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <div>
                        <h1>TrustFlow Security Report</h1>
                        <p style="font-size: 1.1rem; color: #4b5563; margin: 5px 0;">Target: <strong>{esc(meta['target_domain'])}</strong></p>
                        <p style="font-size: 0.9rem; color: #9ca3af; margin: 0;">Scan Completed: {esc(meta['completed_at'] or meta['report_generated_at'])}</p>
                    </div>
                    <div class="score-badge">
                        <div class="score-value">{esc(meta['score'])}</div>
                        <div class="score-grade">Grade: {esc(meta['grade'])}</div>
                    </div>
                </div>

                <div class="nav-tabs">
                    <button class="tab-btn active" onclick="switchTab('executive-tab')">Executive Summary</button>
                    <button class="tab-btn" onclick="switchTab('technical-tab')">Technical Report</button>
                    <button class="tab-btn" onclick="switchTab('compliance-tab')">Compliance Mapping</button>
                </div>

                <!-- Executive Tab -->
                <div id="executive-tab" class="tab-content active">
                    <h2>Executive Overview</h2>
                    <p style="font-size: 1.1rem; color: #374151;">{esc(exec_sum['summary'])}</p>
                    
                    <div class="stats-grid" style="margin-top: 30px;">
                        <div class="stat-card">
                            <div>Assets Discovered</div>
                            <div class="stat-val">{exec_sum['total_assets_discovered']}</div>
                        </div>
                        <div class="stat-card">
                            <div>Vulnerabilities Detected</div>
                            <div class="stat-val">{exec_sum['total_findings']}</div>
                        </div>
                        <div class="stat-card">
                            <div>Critical Findings</div>
                            <div class="stat-val" style="color: #dc2626;">{exec_sum['severity_distribution']['Critical']}</div>
                        </div>
                        <div class="stat-card">
                            <div>High Findings</div>
                            <div class="stat-val" style="color: #ea580c;">{exec_sum['severity_distribution']['High']}</div>
                        </div>
                    </div>

                    <h3>Cloud Provider Distribution</h3>
                    <table style="max-width: 500px;">
                        <thead>
                            <tr>
                                <th>Cloud Provider</th>
                                <th>Asset Count</th>
                            </tr>
                        </thead>
                        <tbody>
                            {"".join(f"<tr><td>{esc(k)}</td><td>{esc(v)}</td></tr>" for k, v in exec_sum['cloud_provider_distribution'].items())}
                        </tbody>
                    </table>
                </div>

                <!-- Technical Tab -->
                <div id="technical-tab" class="tab-content">
                    <h2>Discovered Assets</h2>
                    <table>
                        <thead>
                            <tr>
                                <th>Subdomain / Target</th>
                                <th>IP Address</th>
                                <th>Provider</th>
                                <th>Detected Technologies</th>
                            </tr>
                        </thead>
                        <tbody>
                            {assets_rows}
                        </tbody>
                    </table>

                    <h2>Vulnerability Findings Detail</h2>
                    {findings_html}
                </div>

                <!-- Compliance Tab -->
                <div id="compliance-tab" class="tab-content">
                    <h2>Security Compliance & Standards Mapping</h2>
                    <p>Below is the mapping of detected security issues onto common industry compliance requirements and regulations.</p>
                    <table>
                        <thead>
                            <tr>
                                <th>Finding</th>
                                <th>Severity</th>
                                <th>SOC 2 Trust Criteria</th>
                                <th>ISO 27001 Controls</th>
                                <th>NIST SP 800-53</th>
                                <th>OWASP Top 10 Category</th>
                            </tr>
                        </thead>
                        <tbody>
                            {compliance_rows}
                        </tbody>
                    </table>
                </div>
            </div>
        </body>
        </html>
        """
        return html_content

    def generate_pdf(self) -> bytes:
        """
        Generates a professionally styled PDF byte stream.
        Falls back to a standard plain text file inside a PDF if ReportLab is missing.
        """
        if not REPORTLAB_AVAILABLE:
            # Fallback text representation wrapped in a basic structure
            buffer = BytesIO()
            buffer.write(b"%PDF-1.4\n")
            buffer.write(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
            buffer.write(b"2 0 obj\n<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>\nendobj\n")
            
            summary_text = (
                f"TrustFlow Attack Surface Management Report\n"
                f"==========================================\n"
                f"Target: {self.scan_dict.get('target_domain')}\n"
                f"Score: {self.scan_dict.get('score')} / Grade: {self.scan_dict.get('grade')}\n"
                f"Findings: {len(self.findings_list)} vulnerabilities detected across {len(self.assets_list)} assets.\n\n"
                f"Note: ReportLab was unavailable at the time of PDF generation.\n"
                f"For full visualization, download the HTML or JSON versions of this report."
            ).encode('utf-8')
            
            content_len = len(summary_text) + 100
            buffer.write(f"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n".encode())
            buffer.write(f"4 0 obj\n<< /Length {content_len} >>\nstream\nBT\n/F1 12 Tf\n100 700 Td\n".encode())
            for line in summary_text.split(b"\n"):
                buffer.write(f"({line.decode('utf-8', errors='ignore')}) Tj T*\n".encode())
            buffer.write(b"ET\nendstream\nendobj\n")
            buffer.write(b"xref\n0 5\n0000000000 65535 f\n0000000009 00000 n\n0000000056 00000 n\n0000000111 00000 n\n0000000212 00000 n\n")
            buffer.write(b"trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n345\n%%EOF\n")
            return buffer.getvalue()

        # Actual ReportLab implementation
        buffer = BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=inch*0.75,
            leftMargin=inch*0.75,
            topMargin=inch*0.75,
            bottomMargin=inch*0.75
        )
        
        styles = getSampleStyleSheet()
        
        # Define Custom Styles
        title_style = ParagraphStyle(
            name='DocTitle',
            parent=styles['Heading1'],
            fontName='Helvetica-Bold',
            fontSize=24,
            leading=28,
            textColor=colors.HexColor('#1e3a8a'),
            spaceAfter=15
        )
        
        h1_style = ParagraphStyle(
            name='SectionHeading',
            parent=styles['Heading2'],
            fontName='Helvetica-Bold',
            fontSize=16,
            leading=20,
            textColor=colors.HexColor('#1e3a8a'),
            spaceBefore=15,
            spaceAfter=10,
            keepWithNext=True
        )

        h2_style = ParagraphStyle(
            name='SubSectionHeading',
            parent=styles['Heading3'],
            fontName='Helvetica-Bold',
            fontSize=12,
            leading=16,
            textColor=colors.HexColor('#1e3a8a'),
            spaceBefore=10,
            spaceAfter=6,
            keepWithNext=True
        )

        body_style = ParagraphStyle(
            name='ReportBody',
            parent=styles['BodyText'],
            fontName='Helvetica',
            fontSize=10,
            leading=14,
            spaceAfter=8
        )

        code_style = ParagraphStyle(
            name='RawOutput',
            fontName='Courier',
            fontSize=8,
            leading=10,
            textColor=colors.HexColor('#374151'),
            backColor=colors.HexColor('#f3f4f6'),
            borderColor=colors.HexColor('#e5e7eb'),
            borderWidth=1,
            borderPadding=8,
            spaceBefore=5,
            spaceAfter=10
        )

        story = []

        # Cover Page / Header
        story.append(Paragraph("TrustFlow Attack Surface Scan Report", title_style))
        story.append(Paragraph(f"Target Domain: {self.scan_dict.get('target_domain')}", h2_style))
        story.append(Paragraph(f"Generated At: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}", body_style))
        import html as _html
        _x = lambda v: _html.escape(str(v) if v is not None else "", quote=True)
        story.append(Paragraph(f"Overall Posture Score: <b>{_x(self.scan_dict.get('score'))}</b> (Grade: <b>{_x(self.scan_dict.get('grade'))}</b>)", body_style))
        story.append(Spacer(1, 0.25 * inch))

        # 1. Executive Summary
        story.append(Paragraph("1. Executive Summary", h1_style))
        exec_text = (
            f"An Attack Surface Management scan was conducted on <b>{_x(self.scan_dict.get('target_domain'))}</b>. "
            f"The assessment discovered <b>{len(self.assets_list)}</b> unique subdomains/assets and identified "
            f"<b>{len(self.findings_list)}</b> total security vulnerabilities. Based on these findings, the domain "
            f"was assigned a security grade of <b>{_x(self.scan_dict.get('grade'))}</b> with a posture score of "
            f"<b>{_x(self.scan_dict.get('score'))}</b> (on a scale of 0 to 100, where 100 represents no vulnerabilities)."
        )
        story.append(Paragraph(exec_text, body_style))
        story.append(Spacer(1, 0.15 * inch))

        # Executive Metrics Table
        sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for f in self.findings_list:
            s = f.get("severity", "Low").capitalize()
            if s in sev_counts:
                sev_counts[s] += 1

        stats_data = [
            ["Severity", "Findings Count"],
            ["Critical", str(sev_counts["Critical"])],
            ["High", str(sev_counts["High"])],
            ["Medium", str(sev_counts["Medium"])],
            ["Low", str(sev_counts["Low"])],
        ]
        t = Table(stats_data, colWidths=[2.5*inch, 2.5*inch])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1e3a8a')),
            ('TEXTCOLOR', (0,0), (-1,0), colors.white),
            ('ALIGN', (0,0), (-1,-1), 'CENTER'),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('BOTTOMPADDING', (0,0), (-1,0), 6),
            ('GRID', (0,0), (-1,-1), 1, colors.HexColor('#e5e7eb')),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#f9fafb')])
        ]))
        story.append(t)
        story.append(Spacer(1, 0.25 * inch))

        # 2. Discovered Assets
        story.append(Paragraph("2. Discovered Assets", h1_style))
        story.append(Paragraph("The following domains, subdomains, and cloud assets were discovered on the target infrastructure:", body_style))
        
        assets_table_data = [["Asset Domain", "IP Address", "Cloud Provider", "Technologies"]]
        for a in self.assets_list:
            techs = json.loads(a.get("technology", "[]")) if isinstance(a.get("technology"), str) else a.get("technology", [])
            assets_table_data.append([
                a.get("domain"),
                a.get("ip") or "N/A",
                a.get("provider") or "Unknown",
                ", ".join(techs) if techs else "None"
            ])
            
        assets_table = Table(assets_table_data, colWidths=[2.0*inch, 1.2*inch, 1.2*inch, 2.6*inch])
        assets_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f3f4f6')),
            ('TEXTCOLOR', (0,0), (-1,0), colors.HexColor('#1e3a8a')),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e5e7eb')),
            ('FONTSIZE', (0,0), (-1,-1), 9),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#f9fafb')])
        ]))
        story.append(assets_table)
        story.append(Spacer(1, 0.25 * inch))

        # 3. Technical Vulnerability Details
        story.append(PageBreak())
        story.append(Paragraph("3. Technical Findings & Evidence", h1_style))
        
        for f in self.findings_list:
            cve_str = f" ({_x(f.get('cve_id'))})" if f.get('cve_id') and f.get('cve_id') != "N/A" else ""
            finding_head = f"<b>{_x(f.get('title'))}{cve_str}</b> - [{_x(str(f.get('severity', '')).upper())}]"
            finding_story = []
            
            finding_story.append(Paragraph(finding_head, h2_style))
            finding_story.append(Paragraph(f"<b>CVSS:</b> {_x(f.get('cvss_score') or '0.0')} | <b>CWE:</b> {_x(f.get('cwe_id') or 'N/A')} | <b>Category:</b> {_x(f.get('owasp_category') or 'N/A')}", body_style))
            finding_story.append(Paragraph(f"<b>Business Impact:</b> {_x(f.get('impact'))}", body_style))
            finding_story.append(Paragraph(f"<b>Remediation:</b> {_x(f.get('remediation'))}", body_style))
            
            if f.get("ai_explanation"):
                finding_story.append(Paragraph(f"<b>AI Security Analyst Insight:</b> <i>{_x(f.get('ai_explanation'))}</i>", body_style))
                
            if f.get("request_raw") or f.get("response_raw"):
                req = _x(f.get("request_raw") or "")
                res = _x(f.get("response_raw") or "")
                finding_story.append(Paragraph("<b>Raw Exploit Evidence:</b>", body_style))
                finding_story.append(Paragraph(f"{req}<br/><br/>{res}".replace("\n", "<br/>"), code_style))
                
            finding_story.append(Spacer(1, 0.15 * inch))
            story.append(KeepTogether(finding_story))

        # 4. Compliance Mapping
        story.append(PageBreak())
        story.append(Paragraph("4. Regulatory Compliance Mapping", h1_style))
        story.append(Paragraph("Mapping of discovered vulnerabilities to industry standard controls (SOC 2, ISO 27001, NIST SP 800-53, and OWASP Top 10):", body_style))
        
        compliance_table_data = [["Vulnerability", "Severity", "SOC 2", "ISO 27001", "NIST SP 800-53"]]
        for f in self.findings_list:
            cmap = self._get_compliance_mapping(
                f.get("title", ""), 
                f.get("severity", "Low"), 
                f.get("owasp_category", "")
            )
            compliance_table_data.append([
                f.get("title"),
                f.get("severity"),
                ", ".join(cmap["soc2"]),
                ", ".join(cmap["iso27001"]),
                ", ".join(cmap["nist"])
            ])
            
        compliance_table = Table(compliance_table_data, colWidths=[2.6*inch, 0.9*inch, 1.1*inch, 1.1*inch, 1.3*inch])
        compliance_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f3f4f6')),
            ('TEXTCOLOR', (0,0), (-1,0), colors.HexColor('#1e3a8a')),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e5e7eb')),
            ('FONTSIZE', (0,0), (-1,-1), 8.5),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#f9fafb')])
        ]))
        story.append(compliance_table)

        doc.build(story)
        return buffer.getvalue()
