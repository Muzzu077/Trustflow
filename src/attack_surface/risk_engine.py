"""
TrustFlow Attack Surface Management — Risk Engine

Calculates scan posture scores, maps scores to grades, and implements the
business risk calculation formula: CVSS * Criticality * ExploitAvailability * Exposure * Intel.
"""

from typing import List, Union, Dict, Any

def get_grade(score: int) -> str:
    """
    Converts a posture score (0-100) to a letter grade:
    - A+: 97-100
    - A: 93-96
    - B: 85-92
    - C: 75-84
    - D: 60-74
    - F: <60
    """
    if score >= 97:
        return "A+"
    elif score >= 93:
        return "A"
    elif score >= 85:
        return "B"
    elif score >= 75:
        return "C"
    elif score >= 60:
        return "D"
    else:
        return "F"

def calculate_scan_score(findings: List[Union[Dict[str, Any], Any]]) -> tuple[int, str]:
    """
    Calculates a posture score from 100 down based on findings.
    Deductions:
    - Critical: -20 points
    - High: -10 points
    - Medium: -5 points
    - Low: -2 points
    
    Minimum score is 0.
    Returns (score, grade).
    """
    score = 100
    for finding in findings:
        # Support both SQLAlchemy model instances and raw dicts
        severity = ""
        if isinstance(finding, dict):
            severity = finding.get("severity", "")
        else:
            severity = getattr(finding, "severity", "")
            
        severity_lower = severity.strip().lower() if severity else ""
        
        if severity_lower == "critical":
            score -= 20
        elif severity_lower == "high":
            score -= 10
        elif severity_lower == "medium":
            score -= 5
        elif severity_lower == "low":
            score -= 2
            
    score = max(0, score)
    return score, get_grade(score)

def calculate_business_risk(
    cvss: float,
    criticality: Union[float, str],
    exploit_availability: Union[float, str],
    exposure: Union[float, str],
    intel: Union[float, str]
) -> float:
    """
    Calculates business risk based on the formula:
    Business Risk = CVSS * Criticality * ExploitAvailability * Exposure * Intel

    Supports float values directly, or string mappings for usability.
    
    Default Mappings:
    - Criticality (Asset importance):
        "Critical" -> 2.0, "High" -> 1.5, "Medium" -> 1.0, "Low" -> 0.5
    - ExploitAvailability (Known exploits in the wild):
        "High" / "Active" -> 1.5, "Medium" / "PoC" -> 1.0, "Low" -> 0.5, "None" -> 0.1
    - Exposure (Accessibility of the asset):
        "External" -> 1.5, "Internal" -> 0.5, "None" -> 0.1
    - Intel (Active threat intel campaigns/feeds):
        "High" -> 1.5, "Medium" -> 1.0, "Low" -> 0.5, "None" -> 0.1
    """
    # Mappings
    crit_map = {"critical": 2.0, "high": 1.5, "medium": 1.0, "low": 0.5}
    exploit_map = {"high": 1.5, "active": 1.5, "medium": 1.0, "poc": 1.0, "low": 0.5, "none": 0.1}
    exposure_map = {"external": 1.5, "internal": 0.5, "none": 0.1}
    intel_map = {"high": 1.5, "medium": 1.0, "low": 0.5, "none": 0.1}

    # Helper function to convert to float
    def _to_factor(val: Any, mapping: Dict[str, float], default: float = 1.0) -> float:
        if isinstance(val, (int, float)):
            return float(val)
        if isinstance(val, str):
            cleaned = val.strip().lower()
            return mapping.get(cleaned, default)
        return default

    f_cvss = float(cvss) if cvss is not None else 0.0
    f_crit = _to_factor(criticality, crit_map, default=1.0)
    f_expl = _to_factor(exploit_availability, exploit_map, default=1.0)
    f_expo = _to_factor(exposure, exposure_map, default=1.0)
    f_intel = _to_factor(intel, intel_map, default=1.0)

    raw_score = f_cvss * f_crit * f_expl * f_expo * f_intel
    
    # Return rounded business risk score
    return round(raw_score, 2)
