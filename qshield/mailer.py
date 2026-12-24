"""
Email for real-hardware access requests.

The owner's address is shown on the site so people can ask for access. Sending email from the
server is OPTIONAL: set these environment variables in your hosting dashboard (never in code):

  QSHIELD_OWNER_EMAIL    where requests go (default below)
  QSHIELD_SMTP_HOST      e.g. smtp.gmail.com
  QSHIELD_SMTP_PORT      e.g. 587
  QSHIELD_SMTP_USER      the sending account
  QSHIELD_SMTP_PASSWORD  for Gmail, an "app password" (Google Account > Security > App passwords)

Without SMTP settings, requests are still saved and shown in the owner's console, and the
requester's page offers a button that opens their own email app with the request filled in.
"""

from __future__ import annotations

import os
import smtplib
import threading
from email.message import EmailMessage

OWNER_NAME = "Prattipati Soma Naga Kiran"
DEFAULT_OWNER_EMAIL = "kiranprattipati2006@gmail.com"


def owner_email() -> str:
    return os.environ.get("QSHIELD_OWNER_EMAIL", DEFAULT_OWNER_EMAIL)


def smtp_configured() -> bool:
    return all(os.environ.get(k) for k in ("QSHIELD_SMTP_HOST", "QSHIELD_SMTP_USER", "QSHIELD_SMTP_PASSWORD"))


def _send(to: str, subject: str, body: str, reply_to: str | None = None) -> None:
    msg = EmailMessage()
    msg["From"] = os.environ["QSHIELD_SMTP_USER"]
    msg["To"] = to
    msg["Subject"] = subject
    if reply_to:
        msg["Reply-To"] = reply_to
    msg.set_content(body)
    port = int(os.environ.get("QSHIELD_SMTP_PORT", "587"))
    with smtplib.SMTP(os.environ["QSHIELD_SMTP_HOST"], port, timeout=20) as s:
        s.starttls()
        s.login(os.environ["QSHIELD_SMTP_USER"], os.environ["QSHIELD_SMTP_PASSWORD"])
        s.send_message(msg)


def send_async(to: str, subject: str, body: str, reply_to: str | None = None) -> bool:
    """Send in the background. Returns False (and sends nothing) when SMTP is not configured."""
    if not smtp_configured():
        return False

    def run():
        try:
            _send(to, subject, body, reply_to)
        except Exception as e:   # never break the request because email failed
            print(f"[mail] could not send to {to}: {e}", flush=True)
    threading.Thread(target=run, daemon=True).start()
    return True
