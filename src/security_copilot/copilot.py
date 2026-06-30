import os
import json
import requests
from datetime import datetime, timedelta
from dotenv import load_dotenv

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
load_dotenv(os.path.join(PROJECT_ROOT, '.env'), override=True)

OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
MODELS = [
    "google/gemma-3-27b-it:free",
    "meta-llama/llama-3.3-70b-instruct:free",
    "mistralai/mistral-small-3.1-24b-instruct:free",
    "google/gemma-3-12b-it:free",
]

class SecurityCopilot:
    def __init__(self, db_manager):
        self.db = db_manager
        self.api_key = os.getenv("OPENROUTER_API_KEY", "")

    def ask(self, question: str, tenant_id: int = None, user_role: str = None) -> str:
        """
        Processes natural language questions, extracts database context,
        and generates an LLM security response.
        """
        question_lower = question.lower()
        db_context = ""
        
        # 1. Natural Language Routing Heuristic
        # Querying recent incidents/events
        if "night" in question_lower or "yesterday" in question_lower or "last 24" in question_lower:
            # Last 24 hours
            try:
                session = self.db.Session()
                from src.database import Incident
                one_day_ago = datetime.utcnow() - timedelta(hours=24)
                q = session.query(Incident).filter(Incident.timestamp >= one_day_ago)
                if user_role != "admin" and tenant_id is not None:
                    q = q.filter(Incident.tenant_id == tenant_id)
                incidents = q.all()
                db_context = f"Incidents in the last 24 hours ({len(incidents)} total):\n"
                for inc in incidents[:10]:
                    db_context += f"- [ID: {inc.id}] {inc.attack_type} on user {inc.user} (IP: {inc.ip}) at {inc.timestamp}. Risk Score: {inc.risk_score}. Status: {inc.status}.\n"
                session.close()
            except Exception as e:
                db_context = f"Failed to fetch last 24h incidents: {e}\n"
                
        elif "today" in question_lower or "summarize" in question_lower or "summary" in question_lower:
            # Today's events/incidents
            try:
                session = self.db.Session()
                from src.database import Incident
                today_start = datetime.utcnow().replace(hour=0, minute=0, second=0)
                q = session.query(Incident).filter(Incident.timestamp >= today_start)
                if user_role != "admin" and tenant_id is not None:
                    q = q.filter(Incident.tenant_id == tenant_id)
                incidents = q.all()
                db_context = f"Today's Incidents ({len(incidents)} total):\n"
                for inc in incidents[:15]:
                    db_context += f"- [ID: {inc.id}] {inc.attack_type} (Status: {inc.status}, Risk: {inc.risk_score}) on {inc.user} from {inc.ip}.\n"
                session.close()
            except Exception as e:
                db_context = f"Failed to fetch today's incidents: {e}\n"

        elif "russia" in question_lower or "ru" in question_lower or "china" in question_lower or "cn" in question_lower:
            # Query by country filter
            country_code = "RU" if "russia" in question_lower else "CN"
            try:
                session = self.db.Session()
                from src.database import LogEvent
                q = session.query(LogEvent).filter(LogEvent.country == country_code)
                if user_role != "admin" and tenant_id is not None:
                    q = q.filter(LogEvent.tenant_id == tenant_id)
                events = q.order_by(LogEvent.timestamp.desc()).limit(15).all()
                db_context = f"Recent events flagged from country {country_code} ({len(events)} total shown):\n"
                for ev in events:
                    db_context += f"- [{ev.timestamp}] User: {ev.user}, Action: {ev.action}, Resource: {ev.resource}, Risk Score: {ev.risk_score}, Explanation: {ev.explanation}.\n"
                session.close()
            except Exception as e:
                db_context = f"Failed to fetch geolocation events: {e}\n"

        elif "asset" in question_lower or "risk" in question_lower:
            # Assets most at risk / inventory
            try:
                assets = self.db.fetch_assets(tenant_id=tenant_id, user_role=user_role)
                db_context = f"Asset inventory & risk details ({len(assets)} total assets):\n"
                for a in assets[:15]:
                    # Estimate exposure or fetch vulnerability counts if joined
                    db_context += f"- Hostname: {a.hostname} (IP: {a.ip_address}, Criticality: {a.criticality}, OS: {a.os or 'Linux'}, Env: {a.environment}, Agent: {a.agent_version or '1.0'}).\n"
            except Exception as e:
                db_context = f"Failed to fetch assets: {e}\n"

        elif "vuln" in question_lower or "cve" in question_lower:
            # Vulnerability management details
            try:
                vulns = self.db.fetch_vulnerabilities(tenant_id=tenant_id, user_role=user_role)
                db_context = f"Vulnerability Details ({len(vulns)} total vulnerabilities found):\n"
                for v in vulns[:15]:
                    db_context += f"- CVE: {v.cve} (CVSS: {v.cvss_score}, Severity: {v.severity}, Description: {v.description[:150]}...).\n"
            except Exception as e:
                db_context = f"Failed to fetch vulnerabilities: {e}\n"

        else:
            # Default fallback: fetch last 10 incidents for general context
            try:
                session = self.db.Session()
                from src.database import Incident
                q = session.query(Incident)
                if user_role != "admin" and tenant_id is not None:
                    q = q.filter(Incident.tenant_id == tenant_id)
                incidents = q.order_by(Incident.timestamp.desc()).limit(5).all()
                db_context = "General incident context (last 5 incidents):\n"
                for inc in incidents:
                    db_context += f"- [ID: {inc.id}] {inc.attack_type} on user {inc.user} (IP: {inc.ip}) at {inc.timestamp}. Risk Score: {inc.risk_score}.\n"
                session.close()
            except Exception:
                pass

        # 2. Build Copilot Prompt
        prompt = f"""You are TrustFlow's Security Copilot, an AI-powered security analyst assistant.
The analyst has asked the following question:
"{question}"

[DATABASE SECURITY TELEMETRY CONTEXT]
{db_context or "No specific database context matches the keyword query. Answer based on general security best practices or invite them to search for incidents/assets."}

Respond to the analyst's question in a professional, authoritative, and direct security tone.
Format your answer cleanly in markdown. Focus on detailing root causes, impact, or recommendations as appropriate. Keep it concise.
"""

        # 3. Call OpenRouter
        if not self.api_key:
            return "AI Security Copilot is currently offline. (OPENROUTER_API_KEY is not configured)."

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "HTTP-Referer": "https://github.com/trustflow",
            "X-Title": "TrustFlow Copilot",
            "Content-Type": "application/json",
        }

        for model in MODELS:
            try:
                payload = {
                    "model": model,
                    "messages": [
                        {
                            "role": "system", 
                            "content": "You are TrustFlow's Security Copilot. Respond as an expert Tier-3 cybersecurity investigator. Keep responses clean, structured, and markdown-formatted."
                        },
                        {"role": "user", "content": prompt},
                    ],
                    "temperature": 0.3,
                    "max_tokens": 600,
                }

                response = requests.post(
                    f"{OPENROUTER_BASE_URL}/chat/completions",
                    headers=headers,
                    json=payload,
                    timeout=15,
                )

                if response.status_code == 200:
                    data = response.json()
                    content = data.get("choices", [{}])[0].get("message", {}).get("content", "")
                    if content:
                        return content
            except Exception as e:
                print(f"⚠️ Copilot call failed for model {model}: {e}")
                continue

        return "Security Copilot failed to process the request. Please verify network connectivity."
