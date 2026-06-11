"""Run the full phishing analysis and produce a scored, verdict-bearing report."""
import re
from .parser import parse_email
from .auth import analyze_auth
from .urls import extract_urls, defang
from .attachments import analyze_attachments
from . import reputation

_LURE = ["verify your account", "verify your", "password", "suspended", "urgent",
         "immediately", "unusual activity", "unusual sign-in", "confirm your",
         "invoice", "payment", "gift card", "click here", "update your",
         "account locked", "validate", "sign in to", "wire transfer",
         "tax refund", "bitcoin", "act now", "final notice", "reset your"]
_TAG_RE = re.compile(r"<[^>]+>")


def analyze(raw, do_reputation=True):
    data = parse_email(raw)
    auth = analyze_auth(data)
    urls = extract_urls(data)
    att = analyze_attachments(data)

    findings = list(auth["findings"]) + list(urls["findings"]) + list(att)

    hay = (data["subject"] + " " + (data.get("text") or "") + " " +
           _TAG_RE.sub(" ", data.get("html") or "")).lower()
    hits = sorted({k for k in _LURE if k in hay})
    if hits:
        findings.append({"title": "Lure language", "severity": "low",
                         "score": min(10, 2 * len(hits)),
                         "detail": "phrases: " + ", ".join(hits[:6])})

    rep = {"available": False, "results": []}
    if do_reputation:
        rep = reputation.enrich(urls["domains"] or urls["urls"])
        for r in rep.get("results", []):
            sc = r.get("score", 0) or 0
            if sc >= 70:
                findings.append({"title": "Malicious indicator", "severity": "high", "score": 30,
                                 "detail": "%s flagged %s (%d/100)" % (r["indicator"], r["verdict"], sc)})
            elif sc >= 40:
                findings.append({"title": "Suspicious indicator", "severity": "med", "score": 15,
                                 "detail": "%s %s (%d/100)" % (r["indicator"], r["verdict"], sc)})

    score = min(100, sum(f["score"] for f in findings))
    verdict = "MALICIOUS" if score >= 70 else "SUSPICIOUS" if score >= 40 else "CLEAN"
    findings.sort(key=lambda f: -f["score"])

    return {
        "subject": data["subject"],
        "from": data["from"],
        "reply_to": data["reply_to"],
        "return_path": data["return_path"],
        "auth": {"spf": auth["spf"], "dkim": auth["dkim"], "dmarc": auth["dmarc"]},
        "urls": [defang(u) for u in urls["urls"]],
        "url_count": len(urls["urls"]),
        "attachments": data["attachments"],
        "reputation": rep,
        "findings": findings,
        "score": score,
        "verdict": verdict,
    }
