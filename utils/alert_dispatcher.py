"""
TrustFlow — Thread-Safe Multi-Channel Alert Dispatcher
Supports Telegram, WhatsApp, Email, Slack, and Generic Webhook.
Never mutates os.environ across concurrent tenant requests.
"""
import html
import os
import requests
from datetime import datetime
from dotenv import load_dotenv

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ENV_PATH = os.path.join(PROJECT_ROOT, ".env")

if os.path.exists(_ENV_PATH):
    load_dotenv(_ENV_PATH, override=False)


def _get_severity(risk_score: float) -> str:
    if risk_score >= 80:
        return "CRITICAL"
    if risk_score >= 60:
        return "HIGH"
    if risk_score >= 40:
        return "MEDIUM"
    return "LOW"


def _send_telegram(event: dict, incident_id: int, response_actions: str = "", chat_id: str = None) -> bool:
    try:
        from utils.telegram_alerter import send_alert as tg_send
        return tg_send(event, incident_id, response_actions, chat_id_override=chat_id)
    except Exception as e:
        print(f"Telegram channel error: {e}")
        return False


def _send_whatsapp(event: dict, incident_id: int, response_actions: str = "", to_number: str = None) -> bool:
    try:
        from utils.alerting import trigger_whatsapp_alert
        return trigger_whatsapp_alert(event, incident_id, to_number=to_number) is not None
    except Exception as e:
        print(f"WhatsApp channel error: {e}")
        return False


def _send_email(event: dict, incident_id: int, response_actions: str = "", email_to: str = None) -> bool:
    smtp_user = os.getenv("SMTP_USER", "")
    smtp_pass = os.getenv("SMTP_PASS", "")
    recipient = (email_to or os.getenv("EMAIL_TO", "")).strip()
    if not smtp_user or not smtp_pass or not recipient:
        return False
    try:
        import smtplib
        from email.mime.text import MIMEText
        from email.mime.multipart import MIMEMultipart

        smtp_host = os.getenv("SMTP_HOST", "smtp.gmail.com")
        smtp_port = int(os.getenv("SMTP_PORT", "587"))
        email_from = os.getenv("EMAIL_FROM", "") or smtp_user
        risk = float(event.get("risk_score", 0))
        severity = _get_severity(risk)
        subject = f"[{severity}] TrustFlow Alert — INC-{str(incident_id).zfill(4)}"

        esc_attack = html.escape(str(event.get("attack_type", "unknown")).replace("_", " ").title())
        esc_user = html.escape(str(event.get("user", "N/A")))
        esc_ip = html.escape(str(event.get("ip", "N/A")))
        esc_expl = html.escape(str(event.get("explanation", "")))
        sev_color = "#f03250" if severity == "CRITICAL" else "#ffb800"

        html_body = f"""
        <html><body style="font-family: monospace; background: #0f172a; color: #e2e8f0; padding: 24px;">
        <h2 style="color: #f03250;">TrustFlow Security Alert</h2>
        <table style="border-collapse: collapse; width: 100%;">
            <tr><td style="padding: 6px; color: #94a3b8;">Severity</td><td style="color: {sev_color}">{severity}</td></tr>
            <tr><td style="padding: 6px; color: #94a3b8;">Threat Type</td><td>{esc_attack}</td></tr>
            <tr><td style="padding: 6px; color: #94a3b8;">User</td><td>{esc_user}</td></tr>
            <tr><td style="padding: 6px; color: #94a3b8;">Source IP</td><td>{esc_ip}</td></tr>
            <tr><td style="padding: 6px; color: #94a3b8;">Risk Score</td><td>{risk:.0f}/100</td></tr>
            <tr><td style="padding: 6px; color: #94a3b8;">Incident ID</td><td>INC-{str(incident_id).zfill(4)}</td></tr>
        </table>
        <p style="margin-top: 16px; color: #cbd5e1;">{esc_expl}</p>
        <p style="color: #64748b;">TrustFlow &bull; {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}</p>
        </body></html>
        """
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = email_from
        msg["To"] = recipient
        msg.attach(MIMEText(html_body, "html"))
        with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
            server.starttls()
            server.login(smtp_user, smtp_pass)
            server.sendmail(email_from, [recipient], msg.as_string())
        return True
    except Exception as e:
        print(f"Email send failed: {e}")
        return False


def _send_slack(event: dict, incident_id: int, response_actions: str = "") -> bool:
    slack_url = os.getenv("SLACK_WEBHOOK_URL", "")
    if not slack_url:
        return False
    try:
        risk = float(event.get("risk_score", 0))
        severity = _get_severity(risk)
        color = "#f03250" if severity == "CRITICAL" else "#ff8c00" if severity == "HIGH" else "#ffb800"
        payload = {
            "attachments": [{
                "color": color,
                "title": f"TrustFlow Alert — INC-{str(incident_id).zfill(4)}",
                "fields": [
                    {"title": "Severity", "value": severity, "short": True},
                    {"title": "Threat Type", "value": str(event.get("attack_type", "unknown")).replace("_", " ").title(), "short": True},
                    {"title": "User", "value": str(event.get("user", "N/A")), "short": True},
                    {"title": "Source IP", "value": str(event.get("ip", "N/A")), "short": True},
                    {"title": "Risk Score", "value": f"{risk:.0f}/100", "short": True},
                ],
                "text": str(event.get("explanation", ""))[:300],
                "footer": f"TrustFlow • {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
            }]
        }
        resp = requests.post(slack_url, json=payload, timeout=10)
        return resp.status_code == 200
    except Exception as e:
        print(f"Slack send failed: {e}")
        return False


def _send_webhook(event: dict, incident_id: int, response_actions: str = "") -> bool:
    webhook_url = os.getenv("ALERT_WEBHOOK_URL", "")
    if not webhook_url:
        return False
    try:
        from src.net_safety import validate_outbound_url
        ok, _ = validate_outbound_url(webhook_url)
        if not ok:
            return False
        payload = {
            "incident_id": incident_id,
            "timestamp": datetime.utcnow().isoformat(),
            "severity": _get_severity(float(event.get("risk_score", 0))),
            "attack_type": event.get("attack_type", "unknown"),
            "user": event.get("user", ""),
            "ip": event.get("ip", ""),
            "risk_score": event.get("risk_score", 0),
            "response_actions": response_actions,
            "explanation": event.get("explanation", ""),
        }
        resp = requests.post(webhook_url, json=payload, timeout=10, allow_redirects=False)
        return resp.ok
    except Exception as e:
        print(f"Webhook send failed: {e}")
        return False


def dispatch_alert(event: dict, incident_id: int, response_actions: str = "") -> dict:
    """Dispatch alert using global environment configuration."""
    results = {}
    if os.getenv("ENABLE_TELEGRAM", "false").lower() == "true":
        results["telegram"] = _send_telegram(event, incident_id, response_actions)
    if os.getenv("ENABLE_WHATSAPP", "false").lower() == "true":
        results["whatsapp"] = _send_whatsapp(event, incident_id, response_actions)
    if os.getenv("ENABLE_EMAIL", "false").lower() == "true":
        results["email"] = _send_email(event, incident_id, response_actions)
    if os.getenv("ENABLE_SLACK", "false").lower() == "true":
        results["slack"] = _send_slack(event, incident_id, response_actions)
    if os.getenv("ENABLE_WEBHOOK", "false").lower() == "true":
        results["webhook"] = _send_webhook(event, incident_id, response_actions)
    return results


def trigger_alert(event: dict, incident_id: int) -> dict:
    return dispatch_alert(event, incident_id)


_SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _passes_severity_threshold(event: dict, threshold: str) -> bool:
    risk = float(event.get("risk_score", 0))
    event_sev = _get_severity(risk)
    return _SEVERITY_ORDER.get(event_sev, 0) >= _SEVERITY_ORDER.get((threshold or "HIGH").upper(), 2)


def dispatch_alert_for_user(event: dict, incident_id: int, user, prefs,
                            response_actions: str = "", only_channel: str = None) -> dict:
    """Thread-safe per-tenant dispatch — never mutates os.environ."""
    if prefs is None:
        return {}

    if not only_channel and not _passes_severity_threshold(event, prefs.min_severity):
        return {"skipped": True, "reason": f"below threshold {prefs.min_severity}"}

    results = {}
    tg_chat = getattr(prefs, "telegram_chat_id", None) or None
    wa_num = getattr(prefs, "whatsapp_number", None) or None
    email_to = getattr(prefs, "email_address", None) or None

    if only_channel == "telegram":
        results["telegram"] = _send_telegram(event, incident_id, response_actions, chat_id=tg_chat) if tg_chat else False
    elif only_channel == "whatsapp":
        results["whatsapp"] = _send_whatsapp(event, incident_id, response_actions, to_number=wa_num) if wa_num else False
    elif only_channel == "email":
        results["email"] = _send_email(event, incident_id, response_actions, email_to=email_to) if email_to else False
    elif only_channel:
        results[only_channel] = False
    else:
        if getattr(prefs, "enable_telegram", False) and tg_chat:
            results["telegram"] = _send_telegram(event, incident_id, response_actions, chat_id=tg_chat)
        if getattr(prefs, "enable_whatsapp", False) and wa_num:
            results["whatsapp"] = _send_whatsapp(event, incident_id, response_actions, to_number=wa_num)
        if getattr(prefs, "enable_email", False) and email_to:
            results["email"] = _send_email(event, incident_id, response_actions, email_to=email_to)

    return results
