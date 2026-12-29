import os
from dotenv import load_dotenv

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
env_path = os.path.join(PROJECT_ROOT, ".env")
if os.path.exists(env_path):
    load_dotenv(env_path, override=False)


def trigger_whatsapp_alert(event, incident_id, to_number: str = None):
    """Sends a WhatsApp alert via Twilio SDK. Thread-safe (no global env mutation)."""
    sid = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
    token = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
    sender = os.getenv("TWILIO_WHATSAPP_FROM", "whatsapp:+14155238886").strip()
    recipient = (to_number or os.getenv("TO_WHATSAPP", "")).strip()

    if not sid or not token or not recipient:
        return None

    message = (
        f"TRUSTFLOW ALERT\n\n"
        f"User: {event.get('user', 'N/A')}\n"
        f"Action: {event.get('action', 'N/A')}\n"
        f"Risk Score: {float(event.get('risk_score', 0)):.0f}/100\n\n"
        f"Reason:\n{str(event.get('explanation', ''))[:400]}\n\n"
        f"Incident ID: {incident_id}\n"
    )

    try:
        from twilio.rest import Client
        client = Client(sid, token)
        twilio_msg = client.messages.create(from_=sender, body=message, to=recipient)
        return twilio_msg.sid
    except Exception as e:
        print(f"Failed to send WhatsApp: {e}")
        return None


def send_whatsapp_alert(event_details, incident_id=None, to_number: str = None):
    return trigger_whatsapp_alert(event_details, incident_id, to_number=to_number)


def format_alert_message(event):
    return f"Security Alert: {event.get('user', 'N/A')} - {event.get('risk_score', 0)}"
