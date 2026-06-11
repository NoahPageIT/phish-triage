"""Parse a raw email (.eml / RFC822) into a normalized structure."""
import hashlib
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr, getaddresses


def parse_email(raw):
    """Parse raw bytes/str into a dict of headers, bodies, and attachments."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "replace")
    msg = BytesParser(policy=policy.default).parsebytes(raw)

    def addr(header):
        name, email_ = parseaddr(msg.get(header, "") or "")
        return {"name": name, "email": email_, "domain": _domain(email_)}

    text, html = _bodies(msg)
    return {
        "from": addr("From"),
        "reply_to": addr("Reply-To"),
        "return_path": addr("Return-Path"),
        "to": [e for _, e in getaddresses(msg.get_all("To", []))],
        "subject": msg.get("Subject", "") or "",
        "date": msg.get("Date", "") or "",
        "message_id": msg.get("Message-ID", "") or "",
        "received": msg.get_all("Received", []) or [],
        "auth_results": msg.get_all("Authentication-Results", []) or [],
        "received_spf": msg.get_all("Received-SPF", []) or [],
        "x_mailer": msg.get("X-Mailer", "") or "",
        "text": text,
        "html": html,
        "attachments": _attachments(msg),
    }


def _domain(email_):
    return email_.split("@")[-1].lower() if email_ and "@" in email_ else ""


def _bodies(msg):
    text, html = "", ""
    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        if part.get_content_maintype() == "multipart":
            continue
        disp = (part.get("Content-Disposition") or "").lower()
        if "attachment" in disp:
            continue
        ctype = part.get_content_type()
        try:
            payload = part.get_content()
        except Exception:
            raw = part.get_payload(decode=True)
            payload = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else (raw or "")
        if ctype == "text/plain" and not text:
            text = payload or ""
        elif ctype == "text/html" and not html:
            html = payload or ""
    return text, html


def _attachments(msg):
    out = []
    for part in msg.walk():
        if part.get_content_maintype() == "multipart":
            continue
        disp = (part.get("Content-Disposition") or "").lower()
        filename = part.get_filename()
        if not filename and "attachment" not in disp:
            continue
        if not filename:
            continue
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:
            payload = b""
        out.append({
            "filename": filename,
            "content_type": part.get_content_type(),
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest() if payload else "",
        })
    return out
