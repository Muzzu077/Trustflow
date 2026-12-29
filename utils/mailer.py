"""
Transactional email helper for TrustFlow.

Used for user-directed transactional email like password reset — separate
from alert_dispatcher.py which is for SOC-alert broadcasting.

Reads the same SMTP_HOST / SMTP_PORT / SMTP_USER / SMTP_PASS / EMAIL_FROM
env vars as alert_dispatcher, so operators only configure SMTP once.
"""
from __future__ import annotations

import os
import smtplib
import logging
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

log = logging.getLogger(__name__)


def _smtp_config():
    return {
        "host":     os.getenv("SMTP_HOST", "smtp.gmail.com"),
        "port":     int(os.getenv("SMTP_PORT", "587")),
        "user":     os.getenv("SMTP_USER", ""),
        "password": os.getenv("SMTP_PASS", ""),
        "sender":   os.getenv("EMAIL_FROM") or os.getenv("SMTP_USER", ""),
    }


def is_configured() -> bool:
    cfg = _smtp_config()
    return bool(cfg["user"] and cfg["password"] and cfg["sender"])


def send_email(*, to: str, subject: str, html: str, text: str | None = None) -> bool:
    """
    Send a transactional email. Returns True on success, False on failure.
    Fails soft — logs the error and returns False so callers can generic-respond.
    """
    if not to:
        log.warning("mailer: refusing to send — no recipient")
        return False

    cfg = _smtp_config()
    if not is_configured():
        log.warning("mailer: SMTP not configured (SMTP_USER/PASS/EMAIL_FROM missing); skipping send to %s", to)
        return False

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = cfg["sender"]
    msg["To"] = to

    if text:
        msg.attach(MIMEText(text, "plain", "utf-8"))
    msg.attach(MIMEText(html, "html", "utf-8"))

    try:
        with smtplib.SMTP(cfg["host"], cfg["port"], timeout=15) as server:
            server.starttls()
            server.login(cfg["user"], cfg["password"])
            server.sendmail(cfg["sender"], [to], msg.as_string())
        log.info("mailer: sent %r to %s", subject, to)
        return True
    except Exception as exc:
        log.exception("mailer: SMTP send failed to %s: %s", to, exc)
        return False


# ─── Password reset template ────────────────────────────────────────────
PASSWORD_RESET_SUBJECT = "Reset your TrustFlow access key"


def render_password_reset_email(*, display_name: str, reset_url: str, minutes_valid: int) -> tuple[str, str]:
    """Return (html, text) versions of the reset email, editorial styled."""
    import html as _html
    display_name = display_name or "operator"
    esc_name = _html.escape(display_name, quote=True)
    esc_url = _html.escape(reset_url, quote=True)

    text = (
        f"Hi {display_name},\n\n"
        f"Someone (hopefully you) asked to reset your TrustFlow access key.\n\n"
        f"Open this link within the next {minutes_valid} minutes to set a new one:\n"
        f"{reset_url}\n\n"
        f"If you didn't request this, you can safely ignore this email — your "
        f"current key stays valid.\n\n"
        f"— The TrustFlow operations desk\n"
    )

    html = f"""<!doctype html>
<html>
  <body style="margin:0; padding:0; background:#EDE7DC; font-family: 'Instrument Sans', -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif; color:#14110F;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#EDE7DC; padding:40px 0;">
      <tr>
        <td align="center">
          <table role="presentation" width="560" cellpadding="0" cellspacing="0" style="background:#F2ECE0; border:1px solid rgba(20,17,15,0.14); padding:36px 40px;">
            <tr>
              <td style="font-family: 'JetBrains Mono', ui-monospace, monospace; font-size:11px; letter-spacing:0.24em; text-transform:uppercase; color:#C39A5C; padding-bottom:8px;">
                § ACCESS · RECOVERY
              </td>
            </tr>
            <tr>
              <td style="font-family: Georgia, 'Times New Roman', serif; font-size:32px; line-height:1.1; color:#14110F; letter-spacing:-0.015em; padding-bottom:16px;">
                Reset your <em style="color:#C2410C;">access key</em>.
              </td>
            </tr>
            <tr>
              <td style="font-size:15px; line-height:1.65; color:#3B3630; padding-bottom:24px;">
                Hi {esc_name}, someone (hopefully you) asked to reset the access
                key for your TrustFlow account. Follow the link below to set a new
                one. It expires in <strong>{minutes_valid} minutes</strong>.
              </td>
            </tr>
            <tr>
              <td align="left" style="padding:8px 0 24px;">
                <a href="{esc_url}" style="display:inline-block; background:#14110F; color:#EDE7DC; text-decoration:none; font-weight:600; font-size:14px; padding:14px 22px; border-radius:0;">
                  Reset access key &nbsp;&rarr;
                </a>
              </td>
            </tr>
            <tr>
              <td style="font-family: 'JetBrains Mono', ui-monospace, monospace; font-size:11px; color:#7B7268; line-height:1.6; padding-bottom:8px; word-break:break-all;">
                Or paste this into your browser:<br>
                <span style="color:#14110F;">{esc_url}</span>
              </td>
            </tr>
            <tr>
              <td style="border-top:1px solid rgba(20,17,15,0.14); padding-top:16px; font-size:13px; color:#7B7268; line-height:1.6;">
                Didn't request this? You can safely ignore this email — your
                current access key stays valid and the reset link will expire
                on its own.
              </td>
            </tr>
            <tr>
              <td style="font-family: 'JetBrains Mono', ui-monospace, monospace; font-size:10px; letter-spacing:0.2em; text-transform:uppercase; color:#7B7268; padding-top:24px;">
                TrustFlow · Security Notification · 2026 · Proprietary
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>"""
    return html, text
