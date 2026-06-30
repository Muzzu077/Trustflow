import os
import json
import requests
from dotenv import load_dotenv

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
load_dotenv(os.path.join(PROJECT_ROOT, '.env'), override=True)

OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"

# LLM Fallback Chain
MODELS = [
    "google/gemma-3-27b-it:free",
    "meta-llama/llama-3.3-70b-instruct:free",
    "mistralai/mistral-small-3.1-24b-instruct:free",
    "nousresearch/hermes-3-llama-3.1-405b:free",
    "google/gemma-3-12b-it:free",
    "stepfun/step-3.5-flash:free",
    "qwen/qwen3-coder:free",
]

class AISecurityAnalyst:
    def __init__(self):
        self.api_key = os.getenv("OPENROUTER_API_KEY", "")

    def analyze_incident(self, incident: dict, event_history: list = None, asset_info: dict = None) -> dict:
        """
        Reasons on structured threat findings for an incident.
        Does NOT detect attacks directly, but evaluates the context (RCA, timeline, mitigation).
        Returns a structured dictionary with findings and a threat confidence score (0-100).
        """
        if not self.api_key:
            return {
                "root_cause": "AI security analysis unavailable. OPENROUTER_API_KEY not configured.",
                "timeline": "N/A",
                "mitigation": "Review standard playbook instructions manually.",
                "soc_summary": "AI summary unavailable.",
                "reasoning_score": 50.0
            }

        # Structure the context for the LLM
        history_str = "No recent event history provided."
        if event_history:
            history_str = "\n".join([
                f"- [{ev.get('timestamp')}] {ev.get('user')} @ {ev.get('ip')}: {ev.get('action')} {ev.get('resource')} -> Status: {ev.get('status')}, Risk Score: {ev.get('risk_score')}"
                for ev in event_history[:10]
            ])

        asset_str = "No asset telemetry available."
        if asset_info:
            asset_str = (
                f"Asset Hostname: {asset_info.get('hostname', 'Unknown')}\n"
                f"Criticality Tag: {asset_info.get('criticality', 'Medium')}\n"
                f"Owner: {asset_info.get('owner', 'Unknown')}\n"
                f"Environment: {asset_info.get('environment', 'Production')}\n"
                f"Known Vulnerabilities: {asset_info.get('vulnerabilities', 'None')}"
            )

        prompt = f"""You are TrustFlow's Autonomous AI Security Analyst.
Review the following security incident and context, then perform post-detection reasoning.

[INCIDENT DETAILS]
- Incident ID: {incident.get('id', 'New')}
- Core Attack Type: {incident.get('attack_type', 'unknown')}
- Ingest Risk Score: {incident.get('risk_score', 0)}
- Source IP: {incident.get('ip', 'unknown')}
- User Account: {incident.get('user', 'anonymous')}
- Last Action: {incident.get('action', 'unknown')}
- Last Resource: {incident.get('resource', 'unknown')}
- Initial Explanation: {incident.get('explanation', '')}

[ASSET TELEMETRY]
{asset_str}

[RECENT USER HISTORY LOGS]
{history_str}

Perform a rigorous security reasoning analysis. You must output your analysis EXACTLY in this JSON format. No prefix, no suffix, just pure JSON:
{{
  "soc_summary": "<A professional 2-3 sentence executive/SOC briefing of the incident>",
  "root_cause": "<Detailed analysis of what caused this alert, the attacker's path, and potential exploit technique used>",
  "timeline": "<Step-by-step chronologically reconstructed attack chain or timeline of events>",
  "mitigation": "<Actionable, step-by-step immediate containment and long-term remediation recommendations>",
  "reasoning_score": <A number between 0 and 100 representing your assessment of the threat's legitimacy (0 for obvious false positive, 100 for verified high-severity compromise)>
}}
"""

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "HTTP-Referer": "https://github.com/trustflow",
            "X-Title": "TrustFlow SOC Analyst",
            "Content-Type": "application/json",
        }

        # Try models in order
        for model in MODELS:
            try:
                payload = {
                    "model": model,
                    "messages": [
                        {
                            "role": "system", 
                            "content": "You are a professional Tier-3 SOC analyst. You specialize in incident reasoning and threat analysis. Respond only with a single valid JSON block containing: soc_summary, root_cause, timeline, mitigation, reasoning_score."
                        },
                        {"role": "user", "content": prompt},
                    ],
                    "temperature": 0.2,
                    "max_tokens": 800,
                    "response_format": {"type": "json_object"}
                }

                response = requests.post(
                    f"{OPENROUTER_BASE_URL}/chat/completions",
                    headers=headers,
                    json=payload,
                    timeout=15,
                )

                if response.status_code == 200:
                    res_json = response.json()
                    content = res_json.get("choices", [{}])[0].get("message", {}).get("content", "").strip()
                    
                    # Parse output JSON
                    # Handle cases where model wraps in ```json ... ```
                    if content.startswith("```"):
                        content = content.replace("```json", "", 1).replace("```", "", 1).strip()
                    
                    parsed = json.loads(content)
                    # Verify fields are present
                    required = ["soc_summary", "root_cause", "timeline", "mitigation", "reasoning_score"]
                    if all(k in parsed for k in required):
                        # Clamp reasoning score
                        parsed["reasoning_score"] = float(min(100.0, max(0.0, parsed["reasoning_score"])))
                        return parsed
                        
            except Exception as e:
                print(f"⚠️ AISecurityAnalyst call failed for model {model}: {e}")
                continue

        # Ultimate fallback if all LLM models fail or return bad JSON
        return {
            "soc_summary": f"Alert flagged as potential {incident.get('attack_type', 'anomaly')}.",
            "root_cause": "Initial rules matched. Unable to perform deep LLM reasoning due to connectivity issues.",
            "timeline": f"1. Log parsed at ingress.\n2. Initial threat classification: {incident.get('attack_type')}.",
            "mitigation": "1. Review event path manually.\n2. Verify source IP reputation.",
            "reasoning_score": 60.0
        }
