"""
email_helper.py — Secure SMTP OTP email delivery for HealthCare Portal.

Reads configuration from environment variables (and `.env` if present):
    SMTP_SERVER    (default: smtp.gmail.com; also accepts legacy SMTP_HOST)
    SMTP_PORT      (default: 587; uses SSL when 465, STARTTLS otherwise)
    SMTP_EMAIL     (sender email address; also accepts legacy SMTP_USER)
    SMTP_PASSWORD  (SMTP/App Password; also accepts legacy SMTP_PASS)
    APP_ENV        (development | production, default: development)
"""

import email.utils
import html
import logging
import os
import secrets
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_ENV_PATH = os.path.join(BASE_DIR, ".env")
WORKSPACE_ENV_PATH = os.path.abspath(os.path.join(BASE_DIR, "..", "..", ".env"))
ENV_SEARCH_PATHS = [DEFAULT_ENV_PATH, WORKSPACE_ENV_PATH]

PLACEHOLDER_VALUES = {
    "",
    "your_gmail_address@gmail.com",
    "your_email@gmail.com",
    "your_16_digit_google_app_password",
    "your_16_char_app_password",
}

logger = logging.getLogger("healthcare.email")


def _parse_env_file(env_path: str) -> dict:
    """Parse key=value pairs using python-dotenv when installed, with stdlib fallback."""
    if not env_path or not os.path.isfile(env_path):
        return {}
    try:
        from dotenv import dotenv_values  # type: ignore

        return {k: (v or "") for k, v in dotenv_values(env_path).items() if k}
    except ImportError:
        pass

    parsed = {}
    try:
        with open(env_path, "r", encoding="utf-8-sig") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip()
                if (
                    len(value) >= 2
                    and ((value[0] == '"' and value[-1] == '"') or (value[0] == "'" and value[-1] == "'"))
                ):
                    value = value[1:-1]
                if key:
                    parsed[key] = value
    except OSError:
        pass
    return parsed


def load_env_file(env_path: str = DEFAULT_ENV_PATH) -> None:
    """Load non-empty key=value pairs from .env without overwriting explicit non-empty env vars."""
    paths = [env_path] if env_path and env_path != DEFAULT_ENV_PATH else ENV_SEARCH_PATHS
    for path in paths:
        if not path or not os.path.isfile(path):
            continue
        try:
            from dotenv import load_dotenv  # type: ignore

            load_dotenv(path, override=False)
        except ImportError:
            pass
        for key, value in _parse_env_file(path).items():
            if not (os.environ.get(key) or "").strip() and value:
                os.environ[key] = value


load_env_file()


def get_app_env() -> str:
    return (os.environ.get("APP_ENV") or os.environ.get("FLASK_ENV") or "development").strip().lower()


def _read_setting(*keys: str, default: str = "") -> str:
    """Read a setting from os.environ first, falling back to non-empty values in .env files."""
    for key in keys:
        val = (os.environ.get(key) or "").strip()
        if val:
            return val
    for path in ENV_SEARCH_PATHS:
        parsed = _parse_env_file(path)
        for key in keys:
            val = (parsed.get(key) or "").strip()
            if val:
                return val
    return default


def get_smtp_config() -> dict:
    """Return normalized SMTP configuration from environment variables or .env."""
    server = _read_setting("SMTP_SERVER", "SMTP_HOST", default="smtp.gmail.com")
    raw_port = _read_setting("SMTP_PORT", default="587")
    try:
        port = int(raw_port)
    except ValueError:
        port = 0
    sender_email = _read_setting("SMTP_EMAIL", "SMTP_USER")
    sender_password = _read_setting("SMTP_PASSWORD", "SMTP_PASS")

    # Normalize Gmail 16-character App Passwords if pasted with spaces (e.g. "xxxx xxxx xxxx xxxx")
    if server.lower() == "smtp.gmail.com" and " " in sender_password:
        compact = sender_password.replace(" ", "")
        if len(compact) == 16:
            sender_password = compact

    if sender_email.lower() in PLACEHOLDER_VALUES:
        sender_email = ""
    if sender_password.lower() in PLACEHOLDER_VALUES:
        sender_password = ""

    return {
        "server": server,
        "port": port,
        "email": sender_email,
        "password": sender_password,
        "configured": bool(server and port > 0 and sender_email and sender_password),
    }


def verify_smtp_connection() -> dict:
    """Verify SMTP server connectivity, TLS negotiation, and authentication."""
    cfg = get_smtp_config()
    if not cfg["configured"]:
        return {
            "ok": False,
            "code": "missing_config",
            "error": (
                "Email delivery is not configured on the server. "
                "Please set SMTP_SERVER, SMTP_PORT, SMTP_EMAIL, and a valid 16-character Gmail App Password "
                "for SMTP_PASSWORD in your .env file."
            ),
        }
    try:
        if cfg["port"] == 465:
            with smtplib.SMTP_SSL(cfg["server"], cfg["port"], timeout=15) as smtp:
                smtp.login(cfg["email"], cfg["password"])
        else:
            with smtplib.SMTP(cfg["server"], cfg["port"], timeout=15) as smtp:
                smtp.ehlo()
                try:
                    smtp.starttls()
                    smtp.ehlo()
                except smtplib.SMTPNotSupportedError:
                    if get_app_env() == "production":
                        raise
                smtp.login(cfg["email"], cfg["password"])
        return {"ok": True, "code": None, "error": None}
    except smtplib.SMTPAuthenticationError:
        return {
            "ok": False,
            "code": "smtp_auth",
            "error": "SMTP authentication failed. Verify SMTP_EMAIL and ensure SMTP_PASSWORD is a Gmail App Password (not your regular Gmail password).",
        }
    except (smtplib.SMTPException, OSError) as exc:
        return {
            "ok": False,
            "code": "smtp_error",
            "error": f"Unable to connect to SMTP server ({exc.__class__.__name__}).",
        }


def mask_email(email: str) -> str:
    """Return a privacy-safe masked email address such as r****@gmail.com."""
    value = (email or "").strip()
    if "@" not in value:
        return "your registered email"
    local, domain = value.split("@", 1)
    if not local:
        return f"****@{domain}"
    return f"{local[0]}****@{domain}"


def generate_otp(digits: int = 6) -> str:
    """Generate a cryptographically random N-digit numeric OTP using Python's secrets module."""
    if digits < 4 or digits > 10:
        raise ValueError("OTP digits must be between 4 and 10.")
    lower = 10 ** (digits - 1)
    span = (10 ** digits) - lower
    return str(secrets.randbelow(span) + lower)


def _build_otp_message(
    to_email: str,
    from_email: str,
    otp_code: str,
    recipient_name: str,
    health_id: str,
    purpose: str,
    valid_minutes: int,
) -> MIMEMultipart:
    safe_name = html.escape(recipient_name or "Patient")
    safe_hid = html.escape(health_id or "Registered Account")
    safe_purpose = html.escape(purpose or "Patient Identity Verification")
    safe_otp = html.escape(otp_code)

    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"Healthcare Portal — {purpose or 'Verification'} OTP"
    msg["From"] = f"Healthcare Portal <{from_email}>"
    msg["Reply-To"] = from_email
    msg["To"] = to_email
    msg["Date"] = email.utils.formatdate(localtime=True)
    sender_domain = from_email.split("@")[-1] if "@" in from_email else "gmail.com"
    msg["Message-ID"] = email.utils.make_msgid(domain=sender_domain)

    text_body = (
        f"Healthcare Portal — {purpose}\n\n"
        f"Hello {recipient_name or 'Patient'},\n\n"
        f"Your 6-digit one-time verification code is: {otp_code}\n\n"
        f"Purpose: {purpose}\n"
        f"Health ID: {health_id}\n"
        f"Expires in: {valid_minutes} minutes\n\n"
        "SECURITY WARNING: Do not share this OTP with unauthorized individuals. "
        "Healthcare Portal staff will never ask you for this code unexpectedly. "
        "If you did not initiate this verification, sign in immediately and review your account activity.\n"
    )

    html_body = f"""\
<!DOCTYPE html>
<html lang="en">
<body style="margin:0;padding:0;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" role="presentation">
    <tr>
      <td align="center" style="padding:36px 16px;">
        <table width="580" cellpadding="0" cellspacing="0" role="presentation"
               style="max-width:580px;width:100%;background:#ffffff;border-radius:16px;overflow:hidden;border:1px solid #dbe4ee;box-shadow:0 12px 32px rgba(15,23,42,.10);">
          <tr>
            <td style="background:linear-gradient(135deg,#0f172a,#0d9488);padding:28px 32px;text-align:center;">
              <div style="font-size:12px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:#99f6e4;">
                Healthcare Portal Security
              </div>
              <h1 style="margin:8px 0 4px;color:#ffffff;font-size:22px;font-weight:800;">
                One-Time Verification Code
              </h1>
              <p style="margin:0;color:#cbd5e1;font-size:13px;">
                Your Health, Your Records, Your Control.
              </p>
            </td>
          </tr>
          <tr>
            <td style="padding:32px 34px;color:#334155;">
              <p style="margin:0 0 14px;font-size:15px;">
                Hello <strong style="color:#0f172a;">{safe_name}</strong>,
              </p>
              <p style="margin:0 0 22px;font-size:14px;line-height:1.6;">
                We received a request for <strong>{safe_purpose}</strong> associated with Health ID
                <strong style="color:#0f766e;">{safe_hid}</strong>. Enter the verification code below to proceed:
              </p>

              <div style="background:linear-gradient(135deg,#0f172a,#1e3a8a);border-radius:14px;padding:24px;text-align:center;margin-bottom:22px;">
                <div style="color:#93c5fd;font-size:11px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;margin-bottom:8px;">
                  Verification OTP
                </div>
                <div style="font-size:38px;font-weight:900;letter-spacing:.24em;color:#ffffff;font-family:'Courier New',monospace;">
                  {safe_otp}
                </div>
                <div style="margin-top:10px;color:#e2e8f0;font-size:12.5px;font-weight:600;">
                  Valid for {valid_minutes} minutes &bull; Single-use only
                </div>
              </div>

              <table width="100%" cellpadding="0" cellspacing="0" role="presentation"
                     style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;margin-bottom:20px;">
                <tr>
                  <td style="padding:12px 16px;border-bottom:1px solid #e2e8f0;font-size:13px;">
                    <span style="color:#64748b;font-weight:700;text-transform:uppercase;font-size:11px;">Purpose</span><br>
                    <strong style="color:#0f172a;">{safe_purpose}</strong>
                  </td>
                  <td style="padding:12px 16px;border-bottom:1px solid #e2e8f0;font-size:13px;">
                    <span style="color:#64748b;font-weight:700;text-transform:uppercase;font-size:11px;">Health ID</span><br>
                    <strong style="color:#0f766e;">{safe_hid}</strong>
                  </td>
                </tr>
                <tr>
                  <td colspan="2" style="padding:12px 16px;font-size:13px;">
                    <span style="color:#64748b;font-weight:700;text-transform:uppercase;font-size:11px;">Expiry Notice</span><br>
                    <strong style="color:#b45309;">This code automatically expires in {valid_minutes} minutes.</strong>
                  </td>
                </tr>
              </table>

              <div style="background:#fef2f2;border:1px solid #fecaca;border-radius:10px;padding:14px 16px;color:#991b1b;font-size:12.5px;line-height:1.55;">
                <strong>Security Warning:</strong> Never share this OTP with anyone requesting it unexpectedly by phone, text, or unverified link. Only provide an approval code directly when authorizing an explicit medical access request you approved.
              </div>
            </td>
          </tr>
          <tr>
            <td style="padding:16px 32px;background:#f8fafc;border-top:1px solid #e2e8f0;text-align:center;color:#64748b;font-size:11.5px;">
              Healthcare Portal &bull; Protected by AES-256-GCM encryption &amp; role-based access control
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>
"""

    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))
    return msg


def send_otp_email_detailed(
    to_email: str,
    otp_code: str,
    requester_name: str,
    health_id: str,
    permission: str = "SELF_READ",
    valid_minutes: int = 5,
    purpose: str = "",
) -> dict:
    """
    Send a 6-digit OTP email via configured SMTP server.
    Never falls back to fake/demo success when SMTP credentials are missing.
    Returns dict: {"ok": bool, "code": str|None, "error": str|None, "masked_email": str}.
    """
    masked = mask_email(to_email)
    recipient = (to_email or "").strip()
    if not recipient or "@" not in recipient:
        return {
            "ok": False,
            "code": "invalid_recipient",
            "error": "No valid registered email address is associated with this account.",
            "masked_email": masked,
        }

    cfg = get_smtp_config()
    if not cfg["configured"]:
        logger.warning("SMTP OTP delivery blocked: missing SMTP configuration.")
        return {
            "ok": False,
            "code": "missing_config",
            "error": (
                "Email delivery is not configured on the server. "
                "Please configure SMTP_SERVER, SMTP_PORT, SMTP_EMAIL, and SMTP_PASSWORD in your .env file."
            ),
            "masked_email": masked,
        }

    resolved_purpose = purpose or (
        "Patient Identity Verification"
        if permission == "SELF_READ"
        else f"Authorized Medical Record Access ({permission})"
    )

    msg = _build_otp_message(
        to_email=recipient,
        from_email=cfg["email"],
        otp_code=otp_code,
        recipient_name=requester_name,
        health_id=health_id,
        purpose=resolved_purpose,
        valid_minutes=valid_minutes,
    )

    try:
        refused = {}
        if cfg["port"] == 465:
            with smtplib.SMTP_SSL(cfg["server"], cfg["port"], timeout=15) as smtp:
                smtp.login(cfg["email"], cfg["password"])
                refused = smtp.send_message(msg)
        else:
            with smtplib.SMTP(cfg["server"], cfg["port"], timeout=15) as smtp:
                smtp.ehlo()
                try:
                    smtp.starttls()
                    smtp.ehlo()
                except smtplib.SMTPNotSupportedError:
                    # Allow plain local SMTP servers in controlled dev/test environments
                    if get_app_env() == "production":
                        raise
                smtp.login(cfg["email"], cfg["password"])
                refused = smtp.send_message(msg)

        if refused:
            return {
                "ok": False,
                "code": "smtp_refused",
                "error": "The mail server refused delivery to the registered recipient email address.",
                "masked_email": masked,
            }

        logger.info("OTP email dispatched to %s for Health ID %s.", masked, health_id)
        return {"ok": True, "code": None, "error": None, "masked_email": masked}

    except smtplib.SMTPAuthenticationError:
        logger.error("SMTP authentication failed for configured sender account.")
        return {
            "ok": False,
            "code": "smtp_auth",
            "error": "SMTP authentication failed. Check SMTP_EMAIL and SMTP_PASSWORD (use an App Password for Gmail).",
            "masked_email": masked,
        }
    except (smtplib.SMTPException, OSError) as exc:
        if get_app_env() == "production":
            logger.error("SMTP delivery failed (%s).", exc.__class__.__name__)
        else:
            logger.error("SMTP delivery failed (%s: %s).", exc.__class__.__name__, exc)
        return {
            "ok": False,
            "code": "smtp_error",
            "error": "Unable to deliver the verification OTP email right now. Please verify SMTP settings and try again.",
            "masked_email": masked,
        }


def send_otp_email(
    to_email: str,
    otp_code: str,
    requester_name: str,
    health_id: str,
    permission: str = "SELF_READ",
    valid_minutes: int = 5,
    purpose: str = "",
) -> bool:
    """Boolean wrapper around send_otp_email_detailed()."""
    result = send_otp_email_detailed(
        to_email=to_email,
        otp_code=otp_code,
        requester_name=requester_name,
        health_id=health_id,
        permission=permission,
        valid_minutes=valid_minutes,
        purpose=purpose,
    )
    return bool(result.get("ok"))
