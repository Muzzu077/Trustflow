"""
TrustFlow Attack Surface Management (ASM) Module.

Exposes core functions and engines for asset discovery, vulnerability scanning,
risk scoring, report generation, and automated scan orchestration.
"""

from src.attack_surface.orchestrator import AsmOrchestrator, trigger_scan
from src.attack_surface.discovery import discover_assets
from src.attack_surface.scanner import run_scanner
from src.attack_surface.risk_engine import calculate_scan_score, calculate_business_risk
from src.attack_surface.report_engine import AsmReportEngine
from src.attack_surface.scheduler import check_and_trigger_schedules

__all__ = [
    "AsmOrchestrator",
    "trigger_scan",
    "discover_assets",
    "run_scanner",
    "calculate_scan_score",
    "calculate_business_risk",
    "AsmReportEngine",
    "check_and_trigger_schedules",
]
