import json
from src.attack_surface.report_engine import AsmReportEngine

def generate_scan_report(scan_id: int, tenant_id: int, format_type: str = "json", db = None):
    if db is None:
        import api.main as _main_mod
        import src.database as _db_mod
        db = getattr(_main_mod, "db", None) or getattr(_db_mod, "db", None)
    scan = db.get_asm_scan(scan_id, tenant_id=tenant_id)
    if not scan:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="ASM Scan not found")
    assets = db.get_asm_assets(scan_id=scan_id, tenant_id=tenant_id)
    findings = db.get_asm_findings(scan_id=scan_id, tenant_id=tenant_id)
    engine = AsmReportEngine(scan, assets, findings)
    fmt = (format_type or "json").lower()
    if fmt == "pdf":
        return engine.generate_pdf(), "application/pdf", f"asm_report_scan_{scan_id}.pdf"
    elif fmt == "html":
        return engine.generate_html(), "text/html", f"asm_report_scan_{scan_id}.html"
    else:
        return json.dumps(engine.generate_json()), "application/json", f"asm_report_scan_{scan_id}.json"
